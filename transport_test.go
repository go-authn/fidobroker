// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/fido"
)

func newTransport(t *testing.T, r *running) fido.Transport {
	t.Helper()
	tr := NewClient(r.conn(t), "broker").Transport()
	t.Cleanup(func() { tr.Close() })
	return tr
}

func sendMsg(t *testing.T, tr fido.Transport, ch uint32, cmd byte, data []byte) {
	t.Helper()
	reports, err := fido.Split(ch, cmd, data)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reports {
		if err := tr.Send(r); err != nil {
			t.Fatal(err)
		}
	}
}

func recvMsg(t *testing.T, tr fido.Transport, ch uint32) fido.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rc := fido.NewReassembler(ch)
	for {
		rep, err := tr.Receive(ctx)
		if err != nil {
			t.Fatalf("receive: %v", err)
		}
		m, done, err := rc.Feed(rep)
		if err != nil {
			t.Fatalf("feed: %v", err)
		}
		if done {
			return m
		}
	}
}

func expectSilence(t *testing.T, tr fido.Transport) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if rep, err := tr.Receive(ctx); err == nil {
		t.Fatalf("unexpected report %x", rep)
	}
}

func wantHIDError(t *testing.T, m fido.Message, code byte) {
	t.Helper()
	if m.Cmd != fido.CmdError || !bytes.Equal(m.Data, []byte{code}) {
		t.Fatalf("got cmd %#x data %x, want error %#x", m.Cmd, m.Data, code)
	}
}

func TestVirtualInit(t *testing.T) {
	tr := newTransport(t, start(t, nil))
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	sendMsg(t, tr, fido.BroadcastChannel, fido.CmdInit, nonce)
	m := recvMsg(t, tr, fido.BroadcastChannel)
	if m.Cmd != fido.CmdInit || len(m.Data) != 17 || !bytes.Equal(m.Data[:8], nonce) {
		t.Fatalf("%+v", m)
	}
	if ch := binary.BigEndian.Uint32(m.Data[8:12]); ch != virtualChannel {
		t.Errorf("channel %#x", ch)
	}
	if m.Data[12] != 2 || m.Data[16] != byte(fido.CapCBOR|fido.CapNoMsg) {
		t.Errorf("version/caps: %x", m.Data[12:])
	}
	// INIT on the allocated channel works too (a re-sync).
	sendMsg(t, tr, virtualChannel, fido.CmdInit, nonce)
	if m := recvMsg(t, tr, virtualChannel); m.Cmd != fido.CmdInit {
		t.Fatalf("%+v", m)
	}
	// On any other channel it does not.
	sendMsg(t, tr, 0x01020304, fido.CmdInit, nonce)
	wantHIDError(t, recvMsg(t, tr, 0x01020304), hidErrInvalidCmd)
	// A nonce of the wrong size is refused.
	sendMsg(t, tr, fido.BroadcastChannel, fido.CmdInit, nonce[:7])
	wantHIDError(t, recvMsg(t, tr, fido.BroadcastChannel), hidErrInvalidLen)
	sendMsg(t, tr, fido.BroadcastChannel, fido.CmdInit, append(nonce, 9))
	wantHIDError(t, recvMsg(t, tr, fido.BroadcastChannel), hidErrInvalidLen)
}

func TestVirtualPingWinkCancel(t *testing.T) {
	tr := newTransport(t, start(t, nil))
	big := bytes.Repeat([]byte{0xAB}, 300) // several reports
	sendMsg(t, tr, virtualChannel, fido.CmdPing, big)
	if m := recvMsg(t, tr, virtualChannel); m.Cmd != fido.CmdPing || !bytes.Equal(m.Data, big) {
		t.Fatalf("ping: %d bytes", len(m.Data))
	}
	sendMsg(t, tr, virtualChannel, fido.CmdWink, nil)
	if m := recvMsg(t, tr, virtualChannel); m.Cmd != fido.CmdWink || len(m.Data) != 0 {
		t.Fatalf("wink: %+v", m)
	}
	sendMsg(t, tr, virtualChannel, fido.CmdCancel, nil)
	expectSilence(t, tr)
}

func TestVirtualRefusesU2FAndUnknown(t *testing.T) {
	r := start(t, nil)
	tr := newTransport(t, r)
	sendMsg(t, tr, virtualChannel, fido.CmdMsg, []byte{0, 1, 0, 0})
	wantHIDError(t, recvMsg(t, tr, virtualChannel), hidErrInvalidCmd)
	sendMsg(t, tr, virtualChannel, 0x7E, nil)
	wantHIDError(t, recvMsg(t, tr, virtualChannel), hidErrInvalidCmd)
	if r.be.count() != 0 {
		t.Fatal("reached the key")
	}
}

func TestVirtualCBORChecks(t *testing.T) {
	r := start(t, nil)
	tr := newTransport(t, r)
	sendMsg(t, tr, 0x01020304, fido.CmdCBOR, []byte{CmdGetInfo})
	wantHIDError(t, recvMsg(t, tr, 0x01020304), hidErrInvalidCmd)
	sendMsg(t, tr, virtualChannel, fido.CmdCBOR, nil)
	wantHIDError(t, recvMsg(t, tr, virtualChannel), hidErrInvalidLen)
	if r.be.count() != 0 {
		t.Fatal("reached the key")
	}
}

func TestVirtualCBORStatuses(t *testing.T) {
	r := start(t, nil)
	tr := newTransport(t, r)
	r.be.fn = func(_ context.Context, cmd byte, p []byte) ([]byte, error) { return []byte{0xA1}, nil }
	sendMsg(t, tr, virtualChannel, fido.CmdCBOR, []byte{CmdGetInfo})
	m := recvMsg(t, tr, virtualChannel)
	if m.Cmd != fido.CmdCBOR || !bytes.Equal(m.Data, []byte{0, 0xA1}) {
		t.Fatalf("%+v", m)
	}
	// A policy refusal and a broker fault each carry their vendor status.
	sendMsg(t, tr, virtualChannel, fido.CmdCBOR, []byte{CmdReset})
	if m := recvMsg(t, tr, virtualChannel); m.Cmd != fido.CmdCBOR || !bytes.Equal(m.Data, []byte{StatusPolicy}) {
		t.Fatalf("%+v", m)
	}
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) { return nil, errors.New("x") }
	sendMsg(t, tr, virtualChannel, fido.CmdCBOR, []byte{CmdGetInfo})
	if m := recvMsg(t, tr, virtualChannel); m.Cmd != fido.CmdCBOR || !bytes.Equal(m.Data, []byte{StatusBroker}) {
		t.Fatalf("%+v", m)
	}
	// An authenticator status.
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, &fido.StatusError{Status: 0x2E}
	}
	sendMsg(t, tr, virtualChannel, fido.CmdCBOR, []byte{CmdGetInfo})
	if m := recvMsg(t, tr, virtualChannel); m.Cmd != fido.CmdCBOR || !bytes.Equal(m.Data, []byte{0x2E}) {
		t.Fatalf("%+v", m)
	}
}

func TestVirtualCBORConnectionLost(t *testing.T) {
	a, b := pipePair()
	tr := NewClient(a, "lost").Transport()
	defer tr.Close()
	b.Close()
	sendMsg(t, tr, virtualChannel, fido.CmdCBOR, []byte{CmdGetInfo})
	wantHIDError(t, recvMsg(t, tr, virtualChannel), hidErrOther)
	// The slot is free again: the next one answers (also with an error).
	sendMsg(t, tr, virtualChannel, fido.CmdCBOR, []byte{CmdGetInfo})
	wantHIDError(t, recvMsg(t, tr, virtualChannel), hidErrOther)
}

func TestVirtualBusy(t *testing.T) {
	r := start(t, nil)
	tr := newTransport(t, r)
	entered := make(chan struct{})
	release := make(chan struct{})
	r.be.fn = func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		close(entered)
		<-release
		return []byte{0xA0}, nil
	}
	sendMsg(t, tr, virtualChannel, fido.CmdCBOR, []byte{CmdGetInfo})
	<-entered
	sendMsg(t, tr, virtualChannel, fido.CmdCBOR, []byte{CmdGetInfo})
	wantHIDError(t, recvMsg(t, tr, virtualChannel), hidErrBusy)
	if r.be.count() != 1 {
		t.Fatal("the second request reached the key")
	}
	close(release)
	if m := recvMsg(t, tr, virtualChannel); m.Cmd != fido.CmdCBOR || !bytes.Equal(m.Data, []byte{0, 0xA0}) {
		t.Fatalf("%+v", m)
	}
	// Free again.
	r.be.fn = nil
	sendMsg(t, tr, virtualChannel, fido.CmdCBOR, []byte{CmdGetInfo})
	if m := recvMsg(t, tr, virtualChannel); m.Cmd != fido.CmdCBOR || m.Data[0] != 0 {
		t.Fatalf("%+v", m)
	}
}

func TestVirtualSendValidation(t *testing.T) {
	tr := newTransport(t, start(t, nil))
	if err := tr.Send(make([]byte, 63)); !errors.Is(err, fido.ErrShortPacket) {
		t.Errorf("short: %v", err)
	}
	if err := tr.Send(make([]byte, 65)); !errors.Is(err, fido.ErrShortPacket) {
		t.Errorf("long: %v", err)
	}
	// A continuation packet with nothing to continue is dropped, with no reply.
	cont := make([]byte, fido.ReportSize)
	binary.BigEndian.PutUint32(cont, virtualChannel)
	cont[4] = 0
	if err := tr.Send(cont); err != nil {
		t.Fatal(err)
	}
	expectSilence(t, tr)
}

func TestVirtualDropsHalfBuiltMessage(t *testing.T) {
	r := start(t, nil)
	tr := newTransport(t, r)
	payload := bytes.Repeat([]byte{0x5A}, 200)
	reports, _ := fido.Split(virtualChannel, fido.CmdPing, payload)
	if len(reports) < 2 {
		t.Fatal("test construction")
	}
	tr.Send(reports[0]) // the rest never comes
	// A new initial packet starts over.
	sendMsg(t, tr, virtualChannel, fido.CmdPing, []byte("hi"))
	if m := recvMsg(t, tr, virtualChannel); m.Cmd != fido.CmdPing || string(m.Data) != "hi" {
		t.Fatalf("%+v", m)
	}
	// A continuation for another channel does not complete anything either.
	tr.Send(reports[0])
	other := append([]byte(nil), reports[1]...)
	binary.BigEndian.PutUint32(other, 0x01020304)
	tr.Send(other)
	expectSilence(t, tr)
	// The real continuation completes it.
	for _, rep := range reports[1:] {
		tr.Send(rep)
	}
	if m := recvMsg(t, tr, virtualChannel); m.Cmd != fido.CmdPing || !bytes.Equal(m.Data, payload) {
		t.Fatalf("%+v", m)
	}
}

func TestVirtualClose(t *testing.T) {
	r := start(t, nil)
	cl := NewClient(r.conn(t), "broker")
	tr := cl.Transport()
	if got := tr.Name(); got != "fidobroker broker" {
		t.Errorf("Name = %q", got)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tr.Send(make([]byte, fido.ReportSize)); !errors.Is(err, ErrTransportClosed) {
		t.Errorf("Send: %v", err)
	}
	if _, err := tr.Receive(context.Background()); !errors.Is(err, ErrTransportClosed) {
		t.Errorf("Receive: %v", err)
	}
	if _, err := cl.Do(context.Background(), CmdGetInfo, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("the client stays open: %v", err)
	}
	tr.Close() // twice is harmless
}

func TestVirtualReceiveContext(t *testing.T) {
	tr := newTransport(t, start(t, nil))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tr.Receive(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

// The application's view: fido.Open and Key.CBOR on the broker's transport.
func TestKeyOverBroker(t *testing.T) {
	r := start(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	key, err := fido.Open(ctx, newTransport(t, r))
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()

	// A large request and a large response each span many reports.
	big := mcReq().with(5, cb(fill(3000, 7))).enc()
	reply := fill(5000, 9)
	r.be.fn = func(_ context.Context, cmd byte, p []byte) ([]byte, error) { return reply, nil }
	out, err := key.CBOR(ctx, CmdMakeCredential, big)
	if err != nil || !bytes.Equal(out, reply) {
		t.Fatalf("%d bytes, %v", len(out), err)
	}
	if got := r.be.calls[0]; got.cmd != CmdMakeCredential || !bytes.Equal(got.params, big) {
		t.Fatal("the request changed on the way")
	}

	// A policy refusal is a StatusError with the broker's vendor status.
	_, err = key.CBOR(ctx, CmdReset, nil)
	var se *fido.StatusError
	if !errors.As(err, &se) || byte(se.Status) != StatusPolicy {
		t.Fatalf("%v", err)
	}
	// The key's own error statuses pass through.
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, &fido.StatusError{Status: 0x2E}
	}
	_, err = key.CBOR(ctx, CmdGetInfo, nil)
	if !errors.As(err, &se) || se.Status != 0x2E {
		t.Fatalf("%v", err)
	}
	// Ping and wink are answered locally.
	if _, err := key.Ping(ctx, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(key.String(), "fidobroker") {
		t.Errorf("%s", key)
	}
}
