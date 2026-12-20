// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-authn/fido"
	"github.com/go-authn/fidobroker"
	"github.com/go-authn/ownerlisten"
)

type fakeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newFakeListener() *fakeListener {
	return &fakeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *fakeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *fakeListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "fake" }

// safeBuf is a bytes.Buffer the daemon's goroutines and the test can share.
type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safeBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func swap[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func runArgs(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	cmd := RootCmd()
	var out, errb safeBuf
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	return out.String(), errb.String(), err
}

func TestFlagErrors(t *testing.T) {
	swap(t, &listen, func(string, ownerlisten.Options) (net.Listener, error) {
		t.Fatal("listened despite bad flags")
		return nil, nil
	})
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no listen", []string{"--rp", "example.org"}, "--listen is required"},
		{"no rp", []string{"--listen", "x"}, "at least one --rp"},
		{"bad rp", []string{"--listen", "x", "--rp", ""}, "empty RP ID"},
		{"positional", []string{"--listen", "x", "--rp", "example.org", "extra"}, "unknown command"},
		{"unknown flag", []string{"--bogus"}, "unknown flag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runArgs(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// A listener handed back with an error is not served: the error is the answer.
func TestListenFailure(t *testing.T) {
	boom := errors.New("address in use")
	ln := newFakeListener()
	swap(t, &listen, func(string, ownerlisten.Options) (net.Listener, error) { return ln, boom })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := RootCmd()
	var out, errb safeBuf
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs([]string{"--listen", "x", "--rp", "example.org"})
	err := cmd.ExecuteContext(ctx)
	if !errors.Is(err, boom) || strings.Contains(out.String(), "listening") {
		t.Fatalf("err = %v, out = %q", err, out.String())
	}
}

func TestServesUntilContextEnds(t *testing.T) {
	ln := newFakeListener()
	var gotAddr string
	var gotOpts ownerlisten.Options
	swap(t, &listen, func(addr string, o ownerlisten.Options) (net.Listener, error) {
		gotAddr, gotOpts = addr, o
		return ln, nil
	})
	opened := make(chan struct{}, 1)
	swap(t, &openKey, func(ctx context.Context) (*fido.Key, error) {
		opened <- struct{}{}
		return nil, errors.New("no key plugged in")
	})

	cmd := RootCmd()
	var out, errb safeBuf
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs([]string{"--listen", "alice.sock", "--allow", "alice", "--rp", "example.org", "--rp", "login.example.org"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cmd.ExecuteContext(ctx) }()

	// A client asking for GetInfo reaches openKey, which fails: the daemon
	// answers with a broker failure and stays up.
	a, b := net.Pipe()
	select {
	case ln.conns <- b:
	case <-time.After(5 * time.Second):
		t.Fatal("not accepting")
	}
	cl := fidobroker.NewClient(a, "test")
	defer cl.Close()
	rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer rcancel()
	_, err := cl.Do(rctx, fidobroker.CmdGetInfo, nil)
	var fe *fidobroker.Error
	if !errors.As(err, &fe) || fe.Status != fidobroker.StatusBroker {
		t.Fatalf("err = %v", err)
	}
	select {
	case <-opened:
	default:
		t.Fatal("openKey was not used")
	}
	// A policy refusal is answered without touching the key.
	_, err = cl.Do(rctx, fidobroker.CmdReset, nil)
	if !errors.Is(err, fidobroker.ErrPolicy) {
		t.Fatalf("err = %v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
	if gotAddr != "alice.sock" || gotOpts.Principal != "alice" || gotOpts.OnRefuse == nil {
		t.Errorf("listen(%q, %+v)", gotAddr, gotOpts)
	}
	gotOpts.OnRefuse(ownerlisten.ErrWrongPeer)
	if got := out.String(); !strings.Contains(got, "listening on alice.sock for 2 relying party ID(s)") {
		t.Errorf("stdout = %q", got)
	}
	if got := errb.String(); !strings.Contains(got, "refused connection: the peer is not the allowed account") {
		t.Errorf("stderr = %q", got)
	}
}

// No test opens a real security key: a key plugged in would be asked for a
// touch, and a test run is not a user. TestMain makes the default opener fail,
// and every test that needs a key replaces it with a fake.
func TestMain(m *testing.M) {
	openKey = func(context.Context) (*fido.Key, error) {
		return nil, errors.New("a test tried to open a real security key")
	}
	os.Exit(m.Run())
}

// platformOpen is the daemon's opener on this system. Only its signature is
// checked here: calling it would open a key if one is plugged in, and the
// per-system transports are tested in their own modules.
var _ func(context.Context) (*fido.Key, error) = platformOpen

func TestNoTestOpensARealKey(t *testing.T) {
	if _, err := openKey(context.Background()); err == nil || !strings.Contains(err.Error(), "real security key") {
		t.Fatalf("openKey = %v", err)
	}
}

// With an event log (a Windows service) the refusals and failures go there,
// cleaned, and nothing goes to stderr.
func TestLinesGoToTheEventLogWhenThereIsOne(t *testing.T) {
	var lines []string
	var mu sync.Mutex
	closed := false
	swap(t, &openEventLog, func() (sink, func(), error) {
		return func(level slog.Level, line string) {
				mu.Lock()
				defer mu.Unlock()
				lines = append(lines, level.String()+" "+line)
			}, func() {
				mu.Lock()
				defer mu.Unlock()
				closed = true
			}, nil
	})
	ln := newFakeListener()
	var opts ownerlisten.Options
	swap(t, &listen, func(_ string, o ownerlisten.Options) (net.Listener, error) { opts = o; return ln, nil })
	swap(t, &openKey, func(context.Context) (*fido.Key, error) {
		return nil, errors.New("no key for S-1-5-21-1-2-3-1001\nsecond line")
	})
	cmd := RootCmd()
	var out, errb safeBuf
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs([]string{"--listen", "x", "--allow", "S-1-5-21-1-2-3-1001", "--rp", "example.org"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cmd.ExecuteContext(ctx) }()

	a, b := net.Pipe()
	select {
	case ln.conns <- b:
	case <-time.After(5 * time.Second):
		t.Fatal("not accepting")
	}
	cl := fidobroker.NewClient(a, "test")
	defer cl.Close()
	rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer rcancel()
	if _, err := cl.Do(rctx, fidobroker.CmdGetInfo, nil); err == nil {
		t.Fatal("no error")
	}
	opts.OnRefuse(errors.New("peer S-1-5-21-9-9-9-500 refused"))
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	all := strings.Join(lines, "\n")
	if !strings.Contains(all, "WARN refused connection: the peer was refused") {
		t.Errorf("no refusal in the event log:\n%s", all)
	}
	if !strings.Contains(all, "GetInfo: ") || !strings.Contains(all, "<sid> second line") {
		t.Errorf("the key failure is not in the event log, cleaned:\n%s", all)
	}
	if strings.Contains(all, "S-1-5-21") {
		t.Errorf("a SID reached the event log:\n%s", all)
	}
	if !closed {
		t.Error("the event log was not closed")
	}
	if got := errb.String(); got != "" {
		t.Errorf("stderr = %q", got)
	}
}

// An event log that cannot be opened is a warning on stderr, not the end of the
// daemon: the lines go to stderr.
func TestEventLogUnavailableFallsBackToStderr(t *testing.T) {
	swap(t, &openEventLog, func() (sink, func(), error) { return nil, func() {}, errors.New("no event log") })
	var errb safeBuf
	logf, closeLog := newLogf(&errb)
	defer closeLog()
	logWithoutPanic(t, logf)
	got := errb.String()
	if !strings.Contains(got, "event log cannot be opened") || !strings.Contains(got, "refused: x\n") {
		t.Fatalf("stderr = %q", got)
	}
}

func TestCleanLine(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"plain", "plain"},
		{"a\nb\r\tc\x00d", "a b  c d"},
		{"user S-1-5-21-1-2-3-1001 and S-1-5-18.", "user <sid> and <sid>."},
		{"S-1-", "<sid>"},
		{"S-2-5", "S-2-5"},
	} {
		if got := cleanLine(tc.in); got != tc.want {
			t.Errorf("cleanLine(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	long := cleanLine(strings.Repeat("é", 1000))
	if len(long) > maxLogLine+len(" [truncated]") || !strings.HasSuffix(long, " [truncated]") || !utf8.ValidString(long) {
		t.Errorf("long line: %d bytes, valid %v", len(long), utf8.ValidString(long))
	}
	if got := cleanLine(strings.Repeat("a", maxLogLine)); strings.Contains(got, "truncated") {
		t.Error("a line of exactly maxLogLine bytes was truncated")
	}
}

func TestFirstLineKeepsAPanicsStackOut(t *testing.T) {
	err := errors.New("svc: handler panicked: boom\ngoroutine 7 [running]:\nmain.f(0xc000012345)")
	if got := firstLine(err); got != "svc: handler panicked: boom" {
		t.Errorf("firstLine = %q", got)
	}
}

func TestRefusalText(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{ownerlisten.ErrWrongPeer, "the peer is not the allowed account"},
		{&ownerlisten.RefusedError{Reason: ownerlisten.ErrUnidentified}, "the peer could not be identified"},
		{errors.New("uid 1001"), "the peer was refused"},
	} {
		if got := refusalText(tc.err); got != tc.want {
			t.Errorf("refusalText(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestMainReportsErrors(t *testing.T) {
	var code int
	swap(t, &osExit, func(c int) { code = c })
	swap(t, &listen, func(string, ownerlisten.Options) (net.Listener, error) {
		t.Fatal("listened")
		return nil, nil
	})
	swap(t, &os.Args, []string{"fidobrokerd"})
	main()
	if code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
}
