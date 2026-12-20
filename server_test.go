// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-authn/fido"
)

// pipeListener hands out in-memory connections (net.Pipe has deadlines, and the
// server relies on them).
type pipeListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
	errs chan error // injected Accept errors, read before the connections
}

func newPipeListener() *pipeListener {
	return &pipeListener{ch: make(chan net.Conn), done: make(chan struct{}), errs: make(chan error, 4)}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case err := <-l.errs:
		return nil, err
	default:
	}
	select {
	case c := <-l.ch:
		return c, nil
	case err := <-l.errs:
		return nil, err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

// dial returns the client end, or nil when the server never accepts it.
func (l *pipeListener) dial(wait time.Duration) net.Conn {
	c1, c2 := net.Pipe()
	select {
	case l.ch <- c1:
		return c2
	case <-time.After(wait):
		c1.Close()
		c2.Close()
		return nil
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

type call struct {
	cmd    byte
	params []byte
}

// fakeBackend records calls and answers through fn.
type fakeBackend struct {
	mu    sync.Mutex
	calls []call
	fn    func(ctx context.Context, cmd byte, params []byte) ([]byte, error)
}

func (b *fakeBackend) Do(ctx context.Context, cmd byte, params []byte) ([]byte, error) {
	b.mu.Lock()
	b.calls = append(b.calls, call{cmd, append([]byte(nil), params...)})
	fn := b.fn
	b.mu.Unlock()
	if fn == nil {
		return []byte{0xA0}, nil
	}
	return fn(ctx, cmd, params)
}

func (b *fakeBackend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.calls)
}

type logBuf struct {
	mu    sync.Mutex
	lines []string
}

func (l *logBuf) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, strings.TrimSpace(fmt.Sprintf(format, args...)))
}

func (l *logBuf) joined() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

type running struct {
	l    *pipeListener
	srv  *Server
	be   *fakeBackend
	logs *logBuf
	done chan error
}

func start(t *testing.T, mod func(*Server)) *running {
	t.Helper()
	r := &running{l: newPipeListener(), be: &fakeBackend{}, logs: &logBuf{}, done: make(chan error, 1)}
	r.srv = &Server{Policy: testPolicy(t), Backend: r.be, Logf: r.logs.logf}
	if mod != nil {
		mod(r.srv)
	}
	go func() { r.done <- r.srv.Serve(r.l) }()
	t.Cleanup(func() {
		r.l.Close()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return")
		}
	})
	return r
}

func (r *running) conn(t *testing.T) net.Conn {
	t.Helper()
	c := r.l.dial(5 * time.Second)
	if c == nil {
		t.Fatal("server did not accept")
	}
	// A reply that never comes must fail the test, not wait for ever: the
	// connection is closed after a while, which ends any read on it.
	stop := time.AfterFunc(5*time.Second, func() { c.Close() })
	t.Cleanup(func() { stop.Stop(); c.Close() })
	return c
}

// ask sends one request frame and reads one response frame.
func ask(t *testing.T, c net.Conn, cmd byte, params []byte) (status byte, data []byte) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := WriteFrame(c, append([]byte{cmd}, params...)); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := ReadFrame(c, MaxFrame)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return resp[0], resp[1:]
}

func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("expected the server to close the connection")
	} else if isTimeout(err) {
		t.Fatal("the server did not close the connection")
	}
}

func TestServerRoundTrip(t *testing.T) {
	r := start(t, nil)
	c := r.conn(t)
	r.be.fn = func(_ context.Context, cmd byte, p []byte) ([]byte, error) { return []byte{0xA1, 1, 2}, nil }
	st, data := ask(t, c, CmdGetInfo, nil)
	if st != 0 || !bytes.Equal(data, []byte{0xA1, 1, 2}) {
		t.Fatalf("status %#x data %x", st, data)
	}
	// The original bytes reach the backend, untouched.
	params := mcReq().enc()
	ask(t, c, CmdMakeCredential, params)
	if r.be.count() != 2 || r.be.calls[1].cmd != CmdMakeCredential || !bytes.Equal(r.be.calls[1].params, params) {
		t.Fatalf("calls: %+v", r.be.calls)
	}
}

func TestServerRefusalKeepsConnection(t *testing.T) {
	r := start(t, nil)
	c := r.conn(t)
	st, data := ask(t, c, CmdReset, nil)
	if st != StatusPolicy || !strings.Contains(string(data), "authenticatorReset") {
		t.Fatalf("status %#x %q", st, data)
	}
	if r.be.count() != 0 {
		t.Fatal("a refused request reached the key")
	}
	if !strings.Contains(r.logs.joined(), "refused") {
		t.Errorf("no log line: %q", r.logs.joined())
	}
	if st, _ := ask(t, c, CmdGetInfo, nil); st != 0 {
		t.Fatalf("GetInfo after a refusal: %#x", st)
	}
	if r.be.count() != 1 {
		t.Fatal("GetInfo did not reach the key")
	}
}

func TestServerGetNextAssertionSequence(t *testing.T) {
	r := start(t, nil)
	c := r.conn(t)
	ga, mc := gaReq().enc(), mcReq().enc()

	if st, _ := ask(t, c, CmdGetNextAssertion, nil); st != StatusPolicy {
		t.Fatalf("GNA first: %#x", st)
	}
	if st, _ := ask(t, c, CmdGetAssertion, ga); st != 0 {
		t.Fatalf("GA: %#x", st)
	}
	for i := 0; i < 3; i++ {
		if st, _ := ask(t, c, CmdGetNextAssertion, nil); st != 0 {
			t.Fatalf("GNA %d: %#x", i, st)
		}
	}
	// Any other request ends the series.
	ask(t, c, CmdGetInfo, nil)
	if st, _ := ask(t, c, CmdGetNextAssertion, nil); st != StatusPolicy {
		t.Fatalf("GNA after GetInfo: %#x", st)
	}
	// A refused request ends it too.
	ask(t, c, CmdGetAssertion, ga)
	ask(t, c, CmdReset, nil)
	if st, _ := ask(t, c, CmdGetNextAssertion, nil); st != StatusPolicy {
		t.Fatalf("GNA after a refusal: %#x", st)
	}
	// MakeCredential does not open one.
	ask(t, c, CmdMakeCredential, mc)
	if st, _ := ask(t, c, CmdGetNextAssertion, nil); st != StatusPolicy {
		t.Fatalf("GNA after MakeCredential: %#x", st)
	}
	// A failed GetAssertion does not open one.
	r.be.mu.Lock()
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, &fido.StatusError{Key: "x", Status: 0x2E}
	}
	r.be.mu.Unlock()
	ask(t, c, CmdGetAssertion, ga)
	if st, _ := ask(t, c, CmdGetNextAssertion, nil); st != StatusPolicy {
		t.Fatalf("GNA after a failed GA: %#x", st)
	}
	// A failed GNA ends the series.
	r.be.mu.Lock()
	r.be.fn = nil
	r.be.mu.Unlock()
	ask(t, c, CmdGetAssertion, ga)
	r.be.mu.Lock()
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, &fido.StatusError{Key: "x", Status: 0x30}
	}
	r.be.mu.Unlock()
	if st, _ := ask(t, c, CmdGetNextAssertion, nil); st != 0x30 {
		t.Fatalf("GNA status: %#x", st)
	}
	if st, _ := ask(t, c, CmdGetNextAssertion, nil); st != StatusPolicy {
		t.Fatalf("GNA after a failed GNA: %#x", st)
	}
}

func TestServerGetNextAssertionIsPerConnection(t *testing.T) {
	r := start(t, nil)
	a, b := r.conn(t), r.conn(t)
	ask(t, a, CmdGetAssertion, gaReq().enc())
	if st, _ := ask(t, b, CmdGetNextAssertion, nil); st != StatusPolicy {
		t.Fatalf("another connection's GNA: %#x", st)
	}
	if st, _ := ask(t, a, CmdGetNextAssertion, nil); st != 0 {
		t.Fatalf("own GNA: %#x", st)
	}
}

func TestServerStatusPassthrough(t *testing.T) {
	r := start(t, nil)
	c := r.conn(t)
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, &fido.StatusError{Key: "k", Status: 0x2F}
	}
	st, data := ask(t, c, CmdGetInfo, nil)
	if st != 0x2F || len(data) != 0 {
		t.Fatalf("status %#x data %x", st, data)
	}
	// Wrapped, too.
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, errors.Join(errors.New("ctx"), &fido.StatusError{Key: "k", Status: 0x36})
	}
	if st, _ := ask(t, c, CmdGetInfo, nil); st != 0x36 {
		t.Fatalf("wrapped: %#x", st)
	}
}

func TestServerHidesBackendErrors(t *testing.T) {
	r := start(t, nil)
	c := r.conn(t)
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, errors.New(`open \\?\hid#vid_1050: access denied`)
	}
	st, data := ask(t, c, CmdGetInfo, nil)
	if st != StatusBroker || string(data) != "authenticator unavailable" {
		t.Fatalf("status %#x %q", st, data)
	}
	if !strings.Contains(r.logs.joined(), "access denied") || !strings.Contains(r.logs.joined(), "authenticatorGetInfo") {
		t.Errorf("the operator log lacks the cause: %q", r.logs.joined())
	}
}

func TestServerResponseSizeLimit(t *testing.T) {
	r := start(t, nil)
	c := r.conn(t)
	size := 0
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) { return make([]byte, size), nil }
	size = MaxResponse - 1
	st, data := ask(t, c, CmdGetInfo, nil)
	if st != 0 || len(data) != MaxResponse-1 {
		t.Fatalf("at the limit: status %#x, %d bytes", st, len(data))
	}
	size = MaxResponse
	st, data = ask(t, c, CmdGetInfo, nil)
	if st != StatusBroker || string(data) != "response too large" {
		t.Fatalf("over the limit: status %#x %q", st, data)
	}
	if !strings.Contains(r.logs.joined(), "exceeds") {
		t.Errorf("log: %q", r.logs.joined())
	}
	// The connection survives.
	size = 1
	if st, _ := ask(t, c, CmdGetInfo, nil); st != 0 {
		t.Fatalf("after: %#x", st)
	}
}

func TestServerDisconnectCancelsRequest(t *testing.T) {
	entered := make(chan struct{})
	canceled := make(chan error, 1)
	r := start(t, func(s *Server) {})
	r.be.fn = func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		close(entered)
		<-ctx.Done()
		canceled <- ctx.Err()
		return nil, ctx.Err()
	}
	c := r.conn(t)
	if err := WriteFrame(c, []byte{CmdGetInfo}); err != nil {
		t.Fatal(err)
	}
	<-entered
	c.Close()
	select {
	case err := <-canceled:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ctx error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request was not canceled when the client left")
	}
}

func TestServerStrayByteCancelsRequest(t *testing.T) {
	entered := make(chan struct{})
	canceled := make(chan struct{})
	r := start(t, nil)
	r.be.fn = func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		close(entered)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}
	c := r.conn(t)
	WriteFrame(c, []byte{CmdGetInfo})
	<-entered
	c.Write([]byte{0})
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("not canceled")
	}
	expectClosed(t, c)
}

func TestServerRequestTimeout(t *testing.T) {
	r := start(t, func(s *Server) { s.RequestTimeout = 50 * time.Millisecond })
	r.be.fn = func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	c := r.conn(t)
	t0 := time.Now()
	st, data := ask(t, c, CmdGetInfo, nil)
	if st != StatusBroker || string(data) != "authenticator unavailable" {
		t.Fatalf("status %#x %q", st, data)
	}
	if d := time.Since(t0); d < 40*time.Millisecond || d > 3*time.Second {
		t.Fatalf("took %v", d)
	}
	// The connection is still usable.
	r.be.mu.Lock()
	r.be.fn = nil
	r.be.mu.Unlock()
	if st, _ := ask(t, c, CmdGetInfo, nil); st != 0 {
		t.Fatalf("after the timeout: %#x", st)
	}
}

func TestServerIdleTimeout(t *testing.T) {
	r := start(t, func(s *Server) { s.IdleTimeout = 50 * time.Millisecond })
	c := r.conn(t)
	expectClosed(t, c)
	// A busy connection is not idle: a request in flight outlives the timeout.
	r.be.fn = func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		time.Sleep(150 * time.Millisecond)
		return []byte{1}, nil
	}
	c2 := r.conn(t)
	if st, _ := ask(t, c2, CmdGetInfo, nil); st != 0 {
		t.Fatalf("a slow request was cut: %#x", st)
	}
}

func TestServerIdleTimeoutRestartsPerRequest(t *testing.T) {
	r := start(t, func(s *Server) { s.IdleTimeout = 300 * time.Millisecond })
	c := r.conn(t)
	for i := 0; i < 3; i++ {
		time.Sleep(150 * time.Millisecond)
		if st, _ := ask(t, c, CmdGetInfo, nil); st != 0 {
			t.Fatalf("request %d: %#x", i, st)
		}
	}
}

func TestServerOversizeRequestClosesConnection(t *testing.T) {
	r := start(t, nil)
	c := r.conn(t)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	// MaxRequest+1 bytes is a valid frame length but over the request limit.
	body := make([]byte, MaxRequest+1)
	body[0] = CmdGetInfo
	if err := WriteFrame(c, body); err != nil {
		// The server may close before it has read everything.
		t.Log(err)
	}
	expectClosed(t, c)
	if r.be.count() != 0 {
		t.Fatal("an oversize request reached the key")
	}
}

func TestServerMaxRequestAccepted(t *testing.T) {
	r := start(t, nil)
	c := r.conn(t)
	// A frame of exactly MaxRequest bytes is read; the policy then refuses it
	// (it is not CBOR), and the connection stays open.
	body := make([]byte, MaxRequest)
	body[0] = CmdMakeCredential
	st, _ := ask(t, c, CmdMakeCredential, body[1:])
	if st != StatusPolicy {
		t.Fatalf("status %#x", st)
	}
	if st, _ := ask(t, c, CmdGetInfo, nil); st != 0 {
		t.Fatalf("connection broken: %#x", st)
	}
}

func TestServerMalformedFrames(t *testing.T) {
	r := start(t, nil)
	for name, raw := range map[string][]byte{
		"zero length":    {0, 0, 0, 0},
		"huge length":    {0xff, 0xff, 0xff, 0xff},
		"truncated body": {0, 0, 0, 9, 1, 2},
		"short header":   {0, 0},
	} {
		c := r.conn(t)
		c.SetDeadline(time.Now().Add(5 * time.Second))
		go c.Write(raw)
		if name == "truncated body" || name == "short header" {
			// Close our side after a moment: the server sees EOF mid-frame.
			time.AfterFunc(50*time.Millisecond, func() { c.Close() })
			continue
		}
		expectClosed(t, c)
	}
	if r.be.count() != 0 {
		t.Fatal("a malformed frame reached the key")
	}
}

func TestServerMaxConns(t *testing.T) {
	r := start(t, func(s *Server) { s.MaxConns = 1 })
	first := r.conn(t)
	ask(t, first, CmdGetInfo, nil)
	// One more connection is accepted and held; it is not served.
	held := r.l.dial(150 * time.Millisecond)
	if held == nil {
		t.Fatal("the waiting connection was not accepted")
	}
	defer held.Close()
	// It is not served: the server does not read what it writes.
	held.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
	if err := WriteFrame(held, []byte{CmdGetInfo}); err == nil {
		t.Fatal("a connection past MaxConns was read")
	}
	// MaxConns more may wait (one is with the loop, one in the queue); the
	// next is accepted and closed at once.
	queued := r.l.dial(150 * time.Millisecond)
	if queued == nil {
		t.Fatal("the queued connection was not accepted")
	}
	defer queued.Close()
	shed := r.l.dial(150 * time.Millisecond)
	if shed == nil {
		t.Fatal("the surplus connection was not accepted")
	}
	defer shed.Close()
	expectClosed(t, shed)
	first.Close()
	if st, _ := ask(t, held, CmdGetInfo, nil); st != 0 {
		t.Fatalf("the held connection was not served once the slot was released: %#x", st)
	}
}

// With every slot busy and one connection waiting, closing the listener ends
// Serve promptly: nothing waits on a slot that may never free.
func TestServeStopsWithEverySlotBusy(t *testing.T) {
	l := newPipeListener()
	be := &fakeBackend{fn: func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	srv := &Server{Policy: testPolicy(t), Backend: be, MaxConns: 1}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	busy := l.dial(5 * time.Second)
	defer busy.Close()
	WriteFrame(busy, []byte{CmdGetInfo})
	waiting := l.dial(5 * time.Second)
	if waiting == nil {
		t.Fatal("the waiting connection was not accepted")
	}
	defer waiting.Close()
	time.Sleep(50 * time.Millisecond) // let Serve reach the wait for a slot
	l.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop with every slot busy")
	}
	expectClosed(t, waiting)
}

// The key is one resource for all connections: a series of assertions belongs
// to the connection that opened it, and any request from another connection
// that reaches the key ends it.
func TestServerGetNextAssertionSeriesEndsWhenAnotherConnectionUsesTheKey(t *testing.T) {
	r := start(t, nil)
	a, b := r.conn(t), r.conn(t)
	ga := gaReq().enc()
	if st, _ := ask(t, a, CmdGetAssertion, ga); st != 0 {
		t.Fatalf("A GA: %#x", st)
	}
	if st, _ := ask(t, b, CmdGetAssertion, ga); st != 0 {
		t.Fatalf("B GA: %#x", st)
	}
	before := r.be.count()
	if st, _ := ask(t, a, CmdGetNextAssertion, nil); st != StatusPolicy {
		t.Fatalf("A's GNA after B used the key: %#x", st)
	}
	if r.be.count() != before {
		t.Fatal("A's refused GNA reached the key")
	}
	if st, _ := ask(t, b, CmdGetNextAssertion, nil); st != 0 {
		t.Fatalf("B's own GNA: %#x", st)
	}
	// A refused request of another connection does not touch the key, so it
	// does not end B's series.
	ask(t, a, CmdReset, nil)
	if st, _ := ask(t, b, CmdGetNextAssertion, nil); st != 0 {
		t.Fatalf("B's GNA after A's refused request: %#x", st)
	}
}

// A GetNextAssertion that passed the first look while A held the series is
// refused under the key if another connection used the key while it waited.
func TestServerSeriesIsCheckedAgainUnderTheKey(t *testing.T) {
	r := start(t, nil)
	a, b := r.conn(t), r.conn(t)
	ga := gaReq().enc()
	if st, _ := ask(t, a, CmdGetAssertion, ga); st != 0 {
		t.Fatalf("A GA: %#x", st)
	}
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		entered <- struct{}{}
		<-release
		return []byte{0xA0}, nil
	}
	if err := WriteFrame(b, append([]byte{CmdGetAssertion}, ga...)); err != nil {
		t.Fatal(err)
	}
	<-entered // B holds the key
	if err := WriteFrame(a, []byte{CmdGetNextAssertion}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // A has passed the first look and waits for the key
	close(release)
	a.SetDeadline(time.Now().Add(5 * time.Second))
	resp, err := ReadFrame(a, MaxFrame)
	if err != nil {
		t.Fatal(err)
	}
	if resp[0] != StatusPolicy {
		t.Fatalf("A's GNA after B took the key while it waited: %#x, want StatusPolicy", resp[0])
	}
}

// Waiting for the key gives up with the request's own deadline.
func TestServerWaitForTheKeyHonoursTheRequestTimeout(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	r := start(t, func(s *Server) { s.RequestTimeout = 150 * time.Millisecond })
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		entered <- struct{}{}
		<-release
		return []byte{0xA0}, nil
	}
	defer close(release)
	a, b := r.conn(t), r.conn(t)
	WriteFrame(a, []byte{CmdGetInfo})
	<-entered
	st, _ := ask(t, b, CmdGetInfo, nil)
	if st != StatusBroker {
		t.Fatalf("status %#x, want StatusBroker", st)
	}
	if r.be.count() != 1 {
		t.Fatalf("the waiting request reached the key: %d calls", r.be.count())
	}
}

func TestServerManyConnectionsByDefault(t *testing.T) {
	r := start(t, nil)
	var cs []net.Conn
	for i := 0; i < DefaultMaxConns; i++ {
		c := r.l.dial(5 * time.Second)
		if c == nil {
			t.Fatalf("connection %d not accepted", i)
		}
		cs = append(cs, c)
	}
	for _, c := range cs {
		c.Close()
	}
}

func TestServeSurvivesAcceptErrors(t *testing.T) {
	r := start(t, nil)
	r.l.errs <- errors.New("too many open files")
	r.l.errs <- errors.New("again")
	c := r.conn(t)
	if st, _ := ask(t, c, CmdGetInfo, nil); st != 0 {
		t.Fatalf("status %#x", st)
	}
	if got := r.logs.joined(); !strings.Contains(got, "accept: too many open files") || !strings.Contains(got, "accept: again") {
		t.Errorf("log: %q", got)
	}
}

func TestServeWaitsForConnections(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	l := newPipeListener()
	be := &fakeBackend{fn: func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		close(entered)
		<-release
		return []byte{1}, nil
	}}
	srv := &Server{Policy: testPolicy(t), Backend: be}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	c := l.dial(5 * time.Second)
	defer c.Close()
	WriteFrame(c, []byte{CmdGetInfo})
	<-entered
	l.Close()
	select {
	case <-done:
		t.Fatal("Serve returned with a request in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	// Shutdown closed the connection: the client gets no answer.
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if resp, err := ReadFrame(c, MaxFrame); err == nil {
		t.Fatalf("answered after shutdown: %x", resp)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}

// An idle client does not hold a shutdown for the idle timeout.
func TestServeClosesIdleConnectionsOnShutdown(t *testing.T) {
	l := newPipeListener()
	srv := &Server{Policy: testPolicy(t), Backend: &fakeBackend{}, IdleTimeout: time.Hour}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	c := l.dial(5 * time.Second)
	defer c.Close()
	if status, _ := ask(t, c, CmdGetInfo, nil); status != 0 {
		t.Fatalf("status %#x", status)
	}
	l.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an idle connection held the shutdown")
	}
	expectClosed(t, c)
}

func TestServerWithoutLogger(t *testing.T) {
	r := start(t, func(s *Server) { s.Logf = nil })
	c := r.conn(t)
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) { return nil, errors.New("boom") }
	ask(t, c, CmdGetInfo, nil)
	ask(t, c, CmdReset, nil)
}

func TestOrDefault(t *testing.T) {
	if orDefault(0, time.Second) != time.Second || orDefault(-1, time.Second) != time.Second {
		t.Error("non-positive")
	}
	if orDefault(time.Minute, time.Second) != time.Minute {
		t.Error("positive")
	}
}

func TestIsTimeout(t *testing.T) {
	if isTimeout(io.EOF) || isTimeout(nil) {
		t.Error("EOF is not a timeout")
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	c1.SetReadDeadline(time.Unix(1, 0))
	_, err := c1.Read(make([]byte, 1))
	if !isTimeout(err) {
		t.Errorf("%v", err)
	}
}

func TestServerConcurrentClients(t *testing.T) {
	r := start(t, nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := r.l.dial(5 * time.Second)
			if c == nil {
				t.Error("no connection")
				return
			}
			defer c.Close()
			for j := 0; j < 20; j++ {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if err := WriteFrame(c, []byte{CmdGetInfo}); err != nil {
					t.Error(err)
					return
				}
				if _, err := ReadFrame(c, MaxFrame); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
