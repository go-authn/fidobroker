package fidobroker

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// tctx is a context that ends after a while: a reply that never comes makes
// the test fail instead of waiting for ever.
func tctx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// An error found inside a nested item must be the one Validate reports, not a
// generic length mismatch found at the end.
func TestValidateReportsTheInnerError(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"tag in array", []byte{0x81, 0xC1, 0x00}, "tag"},
		{"tag in array after ok item", []byte{0x82, 0x00, 0xC1, 0x00}, "tag"},
		{"bad text in nested array", []byte{0x81, 0x81, 0x61, 0xFF}, "UTF-8"},
		{"tag as map key", []byte{0xA1, 0xC1, 0x00, 0x00}, "tag"},
		{"bad text as map key", []byte{0xA1, 0x61, 0xFF, 0x00}, "UTF-8"},
		{"tag as map value", []byte{0xA1, 0x00, 0xC1, 0x00}, "tag"},
	}
	for _, c := range cases {
		err := Validate(c.in)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error naming %q", c.name, err, c.want)
		}
	}
}

// writeFails is a connection whose write breaks and whose read would report
// something else: the error Do returns says which one was reached.
type writeFails struct{ net.Conn }

var (
	errWriteBroken = errors.New("write-broken")
	errReadBroken  = errors.New("read-broken")
)

func (writeFails) Write([]byte) (int, error) { return 0, errWriteBroken }
func (writeFails) Read([]byte) (int, error)  { return 0, errReadBroken }

func TestClientReportsAWriteFailure(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	cl := NewClient(writeFails{a}, "wf")
	defer cl.Close()
	_, err := cl.Do(context.Background(), CmdGetInfo, nil)
	if !errors.Is(err, errWriteBroken) {
		t.Fatalf("%v, want the write error and no read", err)
	}
}

func TestServeNeedsPolicyAndBackendOnAClosedListener(t *testing.T) {
	// The listener is closed first: a Serve that wrongly went on would return
	// nil at once instead of the configuration error.
	l := newPipeListener()
	l.Close()
	if err := (&Server{Backend: &fakeBackend{}}).Serve(l); err == nil {
		t.Error("no policy")
	}
	if err := (&Server{Policy: testPolicy(t)}).Serve(l); err == nil {
		t.Error("no backend")
	}
	if err := (&Server{}).Serve(l); err == nil {
		t.Error("neither")
	}
}

// replyFails reads normally and fails every write, like a peer that went away.
type replyFails struct{ net.Conn }

func (replyFails) Write([]byte) (int, error) { return 0, errWriteBroken }

// afterFailedReply serves one request whose reply cannot be written, then
// sends a second one later. The handler must have ended by then.
func afterFailedReply(t *testing.T, first, second []byte) (be *fakeBackend, logs *logBuf) {
	t.Helper()
	be, logs = &fakeBackend{}, &logBuf{}
	s := &Server{Policy: testPolicy(t), Backend: be, Logf: logs.logf, IdleTimeout: 5 * time.Second}
	a, b := net.Pipe()
	defer b.Close()
	done := make(chan struct{})
	go func() { defer close(done); s.handle(replyFails{a}) }()
	if err := WriteFrame(b, first); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the handler went on after its reply failed")
	}
	// The connection is closed now: a second request goes nowhere.
	b.SetWriteDeadline(time.Now().Add(time.Second))
	if err := WriteFrame(b, second); err == nil {
		t.Error("the second request was accepted")
	}
	return be, logs
}

func TestHandleEndsWhenARefusalCannotBeWritten(t *testing.T) {
	_, logs := afterFailedReply(t, []byte{0x07}, []byte{0x07})
	if n := len(logs.lines); n != 1 {
		t.Errorf("%d refusals logged, want 1:\n%s", n, logs.joined())
	}
}

func TestHandleEndsWhenAnAnswerCannotBeWritten(t *testing.T) {
	be, _ := afterFailedReply(t, []byte{CmdGetInfo}, []byte{CmdGetInfo})
	if n := be.count(); n != 1 {
		t.Errorf("%d backend calls, want 1", n)
	}
}
