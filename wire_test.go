// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	for _, n := range []int{1, 2, 255, 256, MaxFrame} {
		var buf bytes.Buffer
		payload := fill(n, 0xAB)
		if err := WriteFrame(&buf, payload); err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if buf.Len() != 4+n {
			t.Fatalf("n=%d: wrote %d bytes", n, buf.Len())
		}
		got, err := ReadFrame(&buf, MaxFrame)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("n=%d: %v", n, err)
		}
	}
}

func TestWriteFrameRefusesBadSizesBeforeWriting(t *testing.T) {
	for _, n := range []int{0, MaxFrame + 1} {
		var buf bytes.Buffer
		err := WriteFrame(&buf, fill(n, 1))
		if !errors.Is(err, ErrFrameSize) {
			t.Errorf("n=%d: %v", n, err)
		}
		if buf.Len() != 0 {
			t.Errorf("n=%d: %d bytes written", n, buf.Len())
		}
	}
}

type failWriter struct{ err error }

func (w failWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriteFrameReportsWriteError(t *testing.T) {
	want := errors.New("boom")
	if err := WriteFrame(failWriter{want}, []byte{1}); err != want {
		t.Fatalf("got %v", err)
	}
}

func TestReadFrameLimits(t *testing.T) {
	frame := func(n uint32) []byte {
		return append([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, fill(8, 7)...)
	}
	cases := []struct {
		name string
		in   []byte
		max  int
		ok   bool
	}{
		{"zero length", frame(0), MaxFrame, false},
		{"over max", frame(5), 4, false},
		{"exactly max", frame(5), 5, true},
		{"max of one accepts one", frame(1), 1, true},
		{"max of one refuses two", frame(2), 1, false},
		{"max zero means MaxFrame", frame(8), 0, true},
		{"max negative means MaxFrame", frame(8), -5, true},
		{"max too large is clamped", frame(MaxFrame + 1), MaxFrame + 1, false},
		{"huge length", frame(0xFFFFFFFF), MaxFrame, false},
	}
	for _, c := range cases {
		got, err := ReadFrame(bytes.NewReader(c.in), c.max)
		if c.ok != (err == nil) {
			t.Errorf("%s: err = %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrFrameSize) {
			t.Errorf("%s: %v is not ErrFrameSize", c.name, err)
		}
		if c.ok && len(got) == 0 {
			t.Errorf("%s: empty body", c.name)
		}
	}
}

func TestReadFrameTruncation(t *testing.T) {
	if _, err := ReadFrame(bytes.NewReader(nil), MaxFrame); err != io.EOF {
		t.Errorf("empty: %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0}), MaxFrame); err != io.ErrUnexpectedEOF {
		t.Errorf("short header: %v", err)
	}
	// Header only: EOF in the body is unexpected, never a clean EOF.
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 3}), MaxFrame); err != io.ErrUnexpectedEOF {
		t.Errorf("no body: %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 3, 1, 2}), MaxFrame); err != io.ErrUnexpectedEOF {
		t.Errorf("short body: %v", err)
	}
}

func TestLimitsAgree(t *testing.T) {
	if MaxRequest+0 > MaxFrame || MaxResponse > MaxFrame {
		t.Fatal("a maximal message does not fit in a frame")
	}
}
