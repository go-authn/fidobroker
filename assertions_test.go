// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/fido"
)

// noPanic runs f and fails the test, by an assertion, when f panics. Several
// guards exist only to keep an index or a nil handle from being used; without
// this a deleted guard shows up as a crash of the whole test binary, which
// says nothing about what the guard is for.
func noPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked: %v", what, r)
		}
	}()
	f()
}

func TestValidateRefusesTruncationWithoutPanicking(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":            nil,
		"one-byte arg":     {0x18},
		"two-byte arg":     {0x19, 0x01},
		"four-byte arg":    {0x1a, 0, 0, 0},
		"eight-byte arg":   {0x1b, 0, 0, 0, 0, 0, 0, 0},
		"string too short": {0x45, 1, 2},
	} {
		noPanic(t, name, func() {
			err := Validate(b)
			if !errors.Is(err, ErrCBOR) {
				t.Errorf("%s: %x: err = %v, want a CBOR refusal", name, b, err)
				return
			}
			want := "truncated"
			if name == "string too short" {
				want = "longer than"
			}
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %x: err = %q, want it to say %q", name, b, err, want)
			}
		})
	}
}

func TestAsBoolReadsExactlyOneByte(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":     nil,
		"two bytes": {0xf4, 0xf4},
	} {
		noPanic(t, name, func() {
			if v, ok := asBool(b); ok || v {
				t.Errorf("%s: asBool(%x) = %v, %v, want false, false", name, b, v, ok)
			}
		})
	}
}

func TestMapDuplicateKeyIsNamed(t *testing.T) {
	// Two equal keys. The order rule would refuse them too, but the reader
	// must be told what is wrong with the request.
	err := Validate([]byte{0xa2, 0x01, 0x00, 0x01, 0x00})
	if !errors.Is(err, ErrCBOR) || !strings.Contains(err.Error(), "duplicate map key") {
		t.Fatalf("err = %v, want the duplicate-key refusal", err)
	}
}

// CTAP 2.1 section 8 (Message Encoding), CTAP2 canonical CBOR encoding form:
// "If the major types are different, the one with the lower value in numerical
// order sorts earlier. If two keys have different lengths, the shorter one
// sorts earlier; if two keys have the same length, the one with the lower value
// in (byte-wise) lexical order sorts earlier."
func TestMapKeysAreOrderedByMajorTypeThenLengthThenBytes(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []byte
		ok   bool
	}{
		// 24 is major type 0 in two bytes (18 18); "" is major type 3 in one
		// byte (60). Major type first: 24 sorts before "". Length alone would
		// say the reverse.
		{"unsigned 24 before the empty text", []byte{0xa2, 0x18, 0x18, 0x00, 0x60, 0x00}, true},
		{"empty text before unsigned 24", []byte{0xa2, 0x60, 0x00, 0x18, 0x18, 0x00}, false},
		// 24 (major 0) before -1 (major 1, one byte): major type again.
		{"unsigned 24 before -1", []byte{0xa2, 0x18, 0x18, 0x00, 0x20, 0x00}, true},
		{"-1 before unsigned 24", []byte{0xa2, 0x20, 0x00, 0x18, 0x18, 0x00}, false},
		// Same major type: the shorter first, then bytewise.
		{"1 before 24", []byte{0xa2, 0x01, 0x00, 0x18, 0x18, 0x00}, true},
		{"24 before 1", []byte{0xa2, 0x18, 0x18, 0x00, 0x01, 0x00}, false},
		{"1 before 2", []byte{0xa2, 0x01, 0x00, 0x02, 0x00}, true},
		{"2 before 1", []byte{0xa2, 0x02, 0x00, 0x01, 0x00}, false},
		// For scalar keys the header byte already grows with the length, so
		// only composite keys separate the length rule from the bytewise
		// one: [1,2] is 3 bytes (82 01 02), [[1,2]] is 4 bytes (81 82 01 02)
		// and is bytewise lower (0x81 < 0x82). The shorter encoding is first.
		{"shorter array key before longer", []byte{0xa2, 0x82, 0x01, 0x02, 0x00, 0x81, 0x82, 0x01, 0x02, 0x00}, true},
		{"longer array key before shorter", []byte{0xa2, 0x81, 0x82, 0x01, 0x02, 0x00, 0x82, 0x01, 0x02, 0x00}, false},
	} {
		err := Validate(tc.in)
		switch {
		case tc.ok && err != nil:
			t.Errorf("%s: refused: %v", tc.name, err)
		case !tc.ok && (!errors.Is(err, ErrCBOR) || !strings.Contains(err.Error(), "canonical order")):
			t.Errorf("%s: err = %v, want the order refusal", tc.name, err)
		}
	}
}

func TestKeyBackendCloseWithoutKeyDoesNotPanic(t *testing.T) {
	// No cleanup that closes it again: a Close that panics must fail here.
	kb := &KeyBackend{Open: func(context.Context) (*fido.Key, error) {
		return nil, errors.New("never opened")
	}}
	noPanic(t, "Close", func() {
		if err := kb.Close(); err != nil {
			t.Errorf("Close without a key = %v, want nil", err)
		}
	})
}

func TestKeyBackendGivesUpWaitingWithoutRunning(t *testing.T) {
	// Not newDevice: its cleanup closes the key under whoever is using it,
	// and when the guard under test is gone that crashes the binary.
	d := &device{r: start(t, nil)}
	kb := &KeyBackend{Open: func(ctx context.Context) (*fido.Key, error) {
		c := d.r.l.dial(5 * time.Second)
		if c == nil {
			return nil, errors.New("device unreachable")
		}
		return fido.Open(ctx, NewClient(c, "device").Transport())
	}}
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	d.r.be.fn = func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, nil
	}
	first := make(chan error, 1)
	go func() {
		_, err := kb.Do(tctx(t), CmdGetInfo, nil)
		first <- err
	}()
	<-entered // the first request holds the key

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	noPanic(t, "Do", func() {
		_, err := kb.Do(ctx, CmdGetInfo, nil)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Do while the key is held = %v, want the deadline", err)
		}
	})
	if n := len(entered); n != 0 {
		t.Errorf("%d more request(s) reached the key after the wait was given up", n)
	}
	// A wait that gave up must not release a key it never held: the request
	// that does hold it still does.
	if n := len(kb.slot); n != 1 {
		t.Errorf("the key is held by one request but the slot holds %d token(s)", n)
	}
	if t.Failed() {
		// The key's holder is in an unknown state now; letting it run on
		// would crash the binary and hide this failure. It ends with the
		// test binary.
		return
	}
	close(release)
	select {
	case err := <-first:
		if err != nil {
			t.Errorf("first request: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the request holding the key never finished")
	}
	kb.Close()
}

func TestServerReturnsWhenTheFrameCannotBeRead(t *testing.T) {
	// A frame that cannot be read ends the connection quietly. Without the
	// guard the handler goes on with an empty request and panics: the test
	// recovers it itself, the server does not.
	logs := &logBuf{}
	s := &Server{Policy: testPolicy(t), Backend: &fakeBackend{}, Logf: logs.logf}
	for name, raw := range map[string][]byte{
		"zero length": {0, 0, 0, 0},
		"huge length": {0xff, 0xff, 0xff, 0xff},
	} {
		cli, srv := pipePair()
		go func() {
			cli.Write(raw)
			time.AfterFunc(5*time.Second, func() { cli.Close() })
		}()
		done := make(chan any, 1)
		go func() {
			defer func() { done <- recover() }()
			s.handle(srv)
		}()
		select {
		case r := <-done:
			if r != nil {
				t.Errorf("%s: handle panicked: %v", name, r)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s: handle did not return", name)
		}
		cli.Close()
	}
}
