// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/fido"
	"github.com/go-authn/ownerlisten"
)

func newTestClient(t *testing.T, r *running) *Client {
	t.Helper()
	c := NewClient(r.conn(t), "broker")
	t.Cleanup(func() { c.Close() })
	return c
}

func TestClientDo(t *testing.T) {
	r := start(t, nil)
	cl := newTestClient(t, r)
	r.be.fn = func(_ context.Context, cmd byte, p []byte) ([]byte, error) { return append([]byte{cmd}, p...), nil }
	got, err := cl.Do(context.Background(), CmdGetInfo, nil)
	if err != nil || !bytes.Equal(got, []byte{CmdGetInfo}) {
		t.Fatalf("%x %v", got, err)
	}
	// And again: the connection carries many requests.
	params := gaReq().enc()
	got, err = cl.Do(context.Background(), CmdGetAssertion, params)
	if err != nil || !bytes.Equal(got, append([]byte{CmdGetAssertion}, params...)) {
		t.Fatalf("%x %v", got, err)
	}
}

func TestClientPolicyRefusal(t *testing.T) {
	r := start(t, nil)
	cl := newTestClient(t, r)
	_, err := cl.Do(context.Background(), CmdReset, nil)
	var be *Error
	if !errors.As(err, &be) || be.Status != StatusPolicy {
		t.Fatalf("%v", err)
	}
	if !errors.Is(err, ErrPolicy) {
		t.Error("errors.Is(ErrPolicy)")
	}
	if !strings.Contains(be.Reason, "authenticatorReset") || !strings.HasPrefix(err.Error(), "fidobroker: refused: ") {
		t.Errorf("%v", err)
	}
	// The client survives a refusal.
	if _, err := cl.Do(context.Background(), CmdGetInfo, nil); err != nil {
		t.Fatal(err)
	}
}

func TestClientBrokerFailure(t *testing.T) {
	r := start(t, nil)
	cl := newTestClient(t, r)
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) { return nil, errors.New("hid gone") }
	_, err := cl.Do(context.Background(), CmdGetInfo, nil)
	var be *Error
	if !errors.As(err, &be) || be.Status != StatusBroker {
		t.Fatalf("%v", err)
	}
	if errors.Is(err, ErrPolicy) {
		t.Error("a broker failure is not a policy refusal")
	}
	if !strings.HasPrefix(err.Error(), "fidobroker: broker failure: ") {
		t.Errorf("%v", err)
	}
}

func TestClientAuthenticatorStatus(t *testing.T) {
	r := start(t, nil)
	cl := newTestClient(t, r)
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, &fido.StatusError{Key: "k", Status: 0x2F}
	}
	_, err := cl.Do(context.Background(), CmdGetInfo, nil)
	var se *fido.StatusError
	if !errors.As(err, &se) || se.Status != 0x2F || se.Key != "broker" {
		t.Fatalf("%#v", err)
	}
	var be *Error
	if errors.As(err, &be) {
		t.Error("an authenticator status is not a broker Error")
	}
}

func TestErrorFormat(t *testing.T) {
	if got := (&Error{Status: 0x05, Reason: "x"}).Error(); got != "fidobroker: status 0x05: x" {
		t.Errorf("%q", got)
	}
	e := &Error{Status: 0x05}
	if e.Is(ErrPolicy) || e.Is(errors.New("other")) {
		t.Error("Is")
	}
	if !(&Error{Status: StatusPolicy}).Is(ErrPolicy) || (&Error{Status: StatusBroker}).Is(ErrPolicy) {
		t.Error("Is(ErrPolicy)")
	}
	if (&Error{Status: StatusPolicy}).Is(ErrCBOR) {
		t.Error("Is(ErrCBOR)")
	}
}

func TestClientRequestSizeLimit(t *testing.T) {
	r := start(t, nil)
	cl := newTestClient(t, r)
	_, err := cl.Do(context.Background(), CmdMakeCredential, make([]byte, MaxRequest))
	if !errors.Is(err, ErrFrameSize) {
		t.Fatalf("%v", err)
	}
	if r.be.count() != 0 {
		t.Fatal("sent")
	}
	// An oversize request is the caller's mistake: the client is still usable.
	if _, err := cl.Do(context.Background(), CmdGetInfo, nil); err != nil {
		t.Fatal(err)
	}
	// Exactly the limit is sent (and refused by the policy, not by the client).
	_, err = cl.Do(context.Background(), CmdMakeCredential, make([]byte, MaxRequest-1))
	var be *Error
	if !errors.As(err, &be) || be.Status != StatusPolicy {
		t.Fatalf("at the limit: %v", err)
	}
}

func TestClientContextEndsRequest(t *testing.T) {
	r := start(t, nil)
	cl := newTestClient(t, r)
	canceled := make(chan struct{})
	r.be.fn = func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := cl.Do(ctx, CmdGetInfo, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("the broker was not told to cancel")
	}
	if _, err := cl.Do(context.Background(), CmdGetInfo, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("after: %v", err)
	}
}

func TestClientContextAlreadyDone(t *testing.T) {
	r := start(t, nil)
	cl := newTestClient(t, r)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cl.Do(ctx, CmdGetInfo, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	if _, err := cl.Do(context.Background(), CmdGetInfo, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("after: %v", err)
	}
}

func TestClientClose(t *testing.T) {
	r := start(t, nil)
	cl := newTestClient(t, r)
	if err := cl.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Do(context.Background(), CmdGetInfo, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("%v", err)
	}
	if r.be.count() != 0 {
		t.Fatal("a closed client sent a request")
	}
}

func TestClientCloseEndsRequestInFlight(t *testing.T) {
	r := start(t, nil)
	cl := newTestClient(t, r)
	entered := make(chan struct{})
	r.be.fn = func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	res := make(chan error, 1)
	go func() {
		_, err := cl.Do(context.Background(), CmdGetInfo, nil)
		res <- err
	}()
	<-entered
	cl.Close()
	select {
	case err := <-res:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end the request")
	}
}

func TestClientConnectionLost(t *testing.T) {
	a, b := net.Pipe()
	cl := NewClient(a, "gone")
	b.Close()
	_, err := cl.Do(context.Background(), CmdGetInfo, nil)
	if err == nil || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("%v", err)
	}
	if _, err := cl.Do(context.Background(), CmdGetInfo, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("after: %v", err)
	}
}

func TestClientRefusesOversizeResponse(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	cl := NewClient(a, "big")
	defer cl.Close()
	go func() {
		ReadFrame(b, MaxFrame)
		// A well-formed frame, one byte over what a client accepts.
		WriteFrame(b, make([]byte, MaxResponse+1))
	}()
	if _, err := cl.Do(context.Background(), CmdGetInfo, nil); err == nil {
		t.Fatal("accepted")
	}
	if _, err := cl.Do(context.Background(), CmdGetInfo, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("after: %v", err)
	}
}

func TestClientAcceptsMaxResponse(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	cl := NewClient(a, "big")
	defer cl.Close()
	go func() {
		ReadFrame(b, MaxFrame)
		WriteFrame(b, make([]byte, MaxResponse))
	}()
	got, err := cl.Do(context.Background(), CmdGetInfo, nil)
	if err != nil || len(got) != MaxResponse-1 {
		t.Fatalf("%d %v", len(got), err)
	}
}

func TestClientRejectsEmptyOrBrokenResponse(t *testing.T) {
	for name, raw := range map[string][]byte{
		"zero length": {0, 0, 0, 0},
		"truncated":   {0, 0, 0, 5, 0},
	} {
		a, b := net.Pipe()
		cl := NewClient(a, "x")
		go func() {
			ReadFrame(b, MaxFrame)
			b.Write(raw)
			b.Close()
		}()
		if _, err := cl.Do(context.Background(), CmdGetInfo, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
		cl.Close()
	}
}

func TestClientConcurrentUse(t *testing.T) {
	r := start(t, nil)
	cl := newTestClient(t, r)
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		go func() {
			_, err := cl.Do(context.Background(), CmdGetInfo, nil)
			errs <- err
		}()
	}
	for i := 0; i < 16; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// TestOverOwnerlisten runs the whole stack on a real listener: ownerlisten,
// Server, Dial and Client, and the virtual key on top.
func TestOverOwnerlisten(t *testing.T) {
	addr := testAddr(t)
	ln, err := ownerlisten.Listen(addr, ownerlisten.Options{})
	if err != nil {
		t.Fatal(err)
	}
	be := &fakeBackend{fn: func(_ context.Context, cmd byte, p []byte) ([]byte, error) { return []byte{0xA0}, nil }}
	srv := &Server{Policy: testPolicy(t), Backend: be}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	defer func() {
		ln.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cl, err := Dial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if out, err := cl.Do(ctx, CmdGetInfo, nil); err != nil || !bytes.Equal(out, []byte{0xA0}) {
		t.Fatalf("%x %v", out, err)
	}
	if _, err := cl.Do(ctx, CmdBioEnrollment, nil); !errors.Is(err, ErrPolicy) {
		t.Fatalf("%v", err)
	}

	// The same through the go-authn/fido interface.
	cl2, err := Dial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	key, err := fido.Open(ctx, cl2.Transport())
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	if out, err := key.CBOR(ctx, CmdGetInfo, nil); err != nil || !bytes.Equal(out, []byte{0xA0}) {
		t.Fatalf("%x %v", out, err)
	}
}

func TestDialFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Dial(ctx, testAddr(t)); err == nil {
		t.Fatal("dialled nothing")
	}
}
