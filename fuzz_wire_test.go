// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"bytes"
	"testing"
)

// FuzzReadFrame feeds arbitrary bytes to the frame reader: it must never panic,
// never return a payload over the limit or an empty one, and what it accepts
// must survive a write/read round trip unchanged.
func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 0x04})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0, 0, 0})
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3})
	f.Add([]byte{0, 0, 0x20, 0, 1})
	f.Add([]byte{0, 0, 0, 2, 0x06, 0xA1, 0xDE, 0xAD})
	f.Fuzz(func(t *testing.T, in []byte) {
		const limit = 64
		p, err := ReadFrame(bytes.NewReader(in), limit)
		if err != nil {
			return
		}
		if len(p) == 0 || len(p) > limit {
			t.Fatalf("payload of %d bytes with limit %d", len(p), limit)
		}
		var buf bytes.Buffer
		if err := WriteFrame(&buf, p); err != nil {
			t.Fatal(err)
		}
		q, err := ReadFrame(&buf, limit)
		if err != nil || !bytes.Equal(p, q) {
			t.Fatalf("round trip: %x -> %x, %v", p, q, err)
		}
	})
}
