// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"bytes"
	"sort"
)

// A tiny canonical CBOR encoder for building requests in tests. It is not the
// code under test: the decoder is.

func hdr(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n < 1<<8:
		return []byte{m | 24, byte(n)}
	case n < 1<<16:
		return []byte{m | 25, byte(n >> 8), byte(n)}
	case n < 1<<32:
		return []byte{m | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return []byte{m | 27, byte(n >> 56), byte(n >> 48), byte(n >> 40), byte(n >> 32), byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

func cu(n uint64) []byte { return hdr(0, n) }
func ct(s string) []byte { return append(hdr(3, uint64(len(s))), s...) }
func cb(b []byte) []byte { return append(hdr(2, uint64(len(b))), b...) }
func carr(items ...[]byte) []byte {
	return append(hdr(4, uint64(len(items))), bytes.Join(items, nil)...)
}

var (
	cfalse = []byte{0xf4}
	ctrue  = []byte{0xf5}
)

// cmapU encodes a map with unsigned integer keys, in key order.
func cmapU(m map[uint64][]byte) []byte {
	keys := make([]uint64, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := hdr(5, uint64(len(keys)))
	for _, k := range keys {
		out = append(out, cu(k)...)
		out = append(out, m[k]...)
	}
	return out
}

// cmapT encodes a map with text keys, in the order given.
func cmapT(kv ...[]byte) []byte {
	return append(hdr(5, uint64(len(kv)/2)), bytes.Join(kv, nil)...)
}

func fill(n int, b byte) []byte { return bytes.Repeat([]byte{b}, n) }
