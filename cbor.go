// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"bytes"
	"encoding/binary"
	"errors"
	"unicode/utf8"
)

// The policy reads a request's CBOR to decide, and then forwards the ORIGINAL
// bytes. The two readers (this one and the key's) must therefore agree on what
// the bytes mean, and the safest way to get that is to accept only the one
// encoding every conforming writer produces. This decoder is deliberately
// narrower than RFC 8949:
//
//   - only definite lengths (no indefinite strings, arrays, maps, no break);
//   - only the shortest encoding of every integer and length (CTAP 2.1
//     section 8's canonical CBOR requires it, and a reader that tolerates a
//     longer one can disagree with one that does not);
//   - no tags;
//   - simple values only false, true and null, and floats of any width;
//   - no duplicate key in a map (a duplicate is the classic way to show two
//     parsers two different requests), and keys in CTAP2 canonical order
//     (lower major type first, then the shorter encoding, then bytewise);
//   - nesting at most maxDepth, at most maxPairs pairs per map and maxArray
//     elements per array;
//   - text strings must be valid UTF-8;
//   - no byte after the item.
//
// It never allocates in proportion to a length it has not first checked against
// the bytes that remain.
const (
	maxDepth = 8
	maxPairs = 256
	maxArray = 1024
)

// ErrCBOR is what every decoder error matches with errors.Is. They are all
// refusals: a request this decoder cannot read is never forwarded.
var ErrCBOR = errors.New("fidobroker: malformed or non-canonical CBOR")

type cborError struct{ why string }

func (e *cborError) Error() string        { return ErrCBOR.Error() + ": " + e.why }
func (e *cborError) Is(target error) bool { return target == ErrCBOR }

func bad(why string) error { return &cborError{why} }

// head reads an item's initial byte and argument. hl is the header's length.
func head(b []byte) (major byte, arg uint64, hl int, err error) {
	if len(b) == 0 {
		return 0, 0, 0, bad("truncated")
	}
	major = b[0] >> 5
	ai := b[0] & 0x1f
	switch {
	case ai < 24:
		return major, uint64(ai), 1, nil
	case ai == 24:
		if len(b) < 2 {
			return 0, 0, 0, bad("truncated")
		}
		arg = uint64(b[1])
		if major != 7 && arg < 24 {
			return 0, 0, 0, bad("integer not in shortest form")
		}
		return major, arg, 2, nil
	case ai == 25:
		if len(b) < 3 {
			return 0, 0, 0, bad("truncated")
		}
		arg = uint64(binary.BigEndian.Uint16(b[1:]))
		if major != 7 && arg < 1<<8 {
			return 0, 0, 0, bad("integer not in shortest form")
		}
		return major, arg, 3, nil
	case ai == 26:
		if len(b) < 5 {
			return 0, 0, 0, bad("truncated")
		}
		arg = uint64(binary.BigEndian.Uint32(b[1:]))
		if major != 7 && arg < 1<<16 {
			return 0, 0, 0, bad("integer not in shortest form")
		}
		return major, arg, 5, nil
	case ai == 27:
		if len(b) < 9 {
			return 0, 0, 0, bad("truncated")
		}
		arg = binary.BigEndian.Uint64(b[1:])
		if major != 7 && arg < 1<<32 {
			return 0, 0, 0, bad("integer not in shortest form")
		}
		return major, arg, 9, nil
	default:
		return 0, 0, 0, bad("indefinite length or reserved additional information")
	}
}

// scan validates the item at the start of b and returns its encoded length.
func scan(b []byte, depth int) (int, error) {
	if depth > maxDepth {
		return 0, bad("nested too deeply")
	}
	major, arg, hl, err := head(b)
	if err != nil {
		return 0, err
	}
	switch major {
	case 0, 1:
		return hl, nil
	case 2, 3:
		if arg > uint64(len(b)-hl) {
			return 0, bad("string longer than the bytes that remain")
		}
		n := hl + int(arg)
		if major == 3 && !utf8.Valid(b[hl:n]) {
			return 0, bad("text string is not UTF-8")
		}
		return n, nil
	case 4:
		if arg > maxArray || arg > uint64(len(b)-hl) {
			return 0, bad("array too long")
		}
		n := hl
		for i := uint64(0); i < arg; i++ {
			m, err := scan(b[n:], depth+1)
			if err != nil {
				return 0, err
			}
			n += m
		}
		return n, nil
	case 5:
		if arg > maxPairs || arg > uint64(len(b)-hl) {
			return 0, bad("map too long")
		}
		n := hl
		seen := make(map[string]struct{}, arg)
		var prev []byte
		for i := uint64(0); i < arg; i++ {
			m, err := scan(b[n:], depth+1)
			if err != nil {
				return 0, err
			}
			k := string(b[n : n+m])
			if _, dup := seen[k]; dup {
				return 0, bad("duplicate map key")
			}
			seen[k] = struct{}{}
			// CTAP2 canonical CBOR: keys sorted by major type, then length,
			// then bytewise (see keyAfter). A reader that sorts and one that does
			// not could otherwise see two different requests.
			if i > 0 && !keyAfter(prev, b[n:n+m]) {
				return 0, bad("map keys not in canonical order")
			}
			prev = b[n : n+m]
			n += m
			m, err = scan(b[n:], depth+1)
			if err != nil {
				return 0, err
			}
			n += m
		}
		return n, nil
	case 6:
		return 0, bad("tag")
	default: // 7
		switch b[0] & 0x1f {
		case 20, 21, 22:
			return 1, nil
		case 25, 26, 27:
			return hl, nil
		}
		return 0, bad("simple value other than false, true, null")
	}
}

// keyAfter reports whether encoded key k sorts strictly after prev in the CTAP2
// canonical CBOR encoding form. CTAP 2.1 (errata 2022-06-21) section 8, Message
// Encoding: "If the major types are different, the one with the lower value in
// numerical order sorts earlier. If two keys have different lengths, the
// shorter one sorts earlier; if two keys have the same length, the one with the
// lower value in (byte-wise) lexical order sorts earlier."
func keyAfter(prev, k []byte) bool {
	if mp, mk := prev[0]>>5, k[0]>>5; mp != mk {
		return mp < mk
	}
	if len(prev) != len(k) {
		return len(prev) < len(k)
	}
	return bytes.Compare(prev, k) < 0
}

// Validate reports whether b is exactly one item this decoder accepts.
func Validate(b []byte) error {
	n, err := scan(b, 0)
	if err != nil {
		return err
	}
	if n != len(b) {
		return bad("bytes after the item")
	}
	return nil
}

// pair is one entry of a decoded map, both halves still encoded.
type pair struct{ key, val []byte }

// entries returns the pairs of the map that b is. b must hold exactly one map.
func entries(b []byte) ([]pair, error) {
	if err := Validate(b); err != nil {
		return nil, err
	}
	major, arg, hl, _ := head(b)
	if major != 5 {
		return nil, bad("not a map")
	}
	out := make([]pair, 0, arg)
	n := hl
	for i := uint64(0); i < arg; i++ {
		kl, _ := scan(b[n:], 1)
		k := b[n : n+kl]
		n += kl
		vl, _ := scan(b[n:], 1)
		out = append(out, pair{k, b[n : n+vl]})
		n += vl
	}
	return out, nil
}

// uintMap decodes a map whose keys are all unsigned integers, the shape of
// every CTAP2 request (CTAP 2.1 section 8.1: parameters are a CBOR map with
// unsigned integer keys). The values stay encoded.
func uintMap(b []byte) (map[uint64][]byte, error) {
	ps, err := entries(b)
	if err != nil {
		return nil, err
	}
	m := make(map[uint64][]byte, len(ps))
	for _, p := range ps {
		k, ok := asUint(p.key)
		if !ok {
			return nil, bad("map key is not an unsigned integer")
		}
		m[k] = p.val
	}
	return m, nil
}

// textMap decodes a map whose keys are all text strings.
func textMap(b []byte) (map[string][]byte, error) {
	ps, err := entries(b)
	if err != nil {
		return nil, err
	}
	m := make(map[string][]byte, len(ps))
	for _, p := range ps {
		k, ok := asText(p.key)
		if !ok {
			return nil, bad("map key is not a text string")
		}
		m[k] = p.val
	}
	return m, nil
}

// asUint reads an encoded unsigned integer.
func asUint(b []byte) (uint64, bool) {
	major, arg, hl, err := head(b)
	if err != nil || major != 0 || hl != len(b) {
		return 0, false
	}
	return arg, true
}

// asText reads an encoded text string.
func asText(b []byte) (string, bool) {
	major, arg, hl, err := head(b)
	if err != nil || major != 3 || uint64(len(b)-hl) != arg {
		return "", false
	}
	return string(b[hl:]), true
}

// asBytes reads an encoded byte string.
func asBytes(b []byte) ([]byte, bool) {
	major, arg, hl, err := head(b)
	if err != nil || major != 2 || uint64(len(b)-hl) != arg {
		return nil, false
	}
	return b[hl:], true
}

// asBool reads an encoded false or true.
func asBool(b []byte) (v, ok bool) {
	if len(b) != 1 {
		return false, false
	}
	switch b[0] {
	case 0xf4:
		return false, true
	case 0xf5:
		return true, true
	}
	return false, false
}
