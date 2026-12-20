// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

// Package fidobroker is a narrow privileged broker for FIDO2 authenticators.
//
// On Windows, raw FIDO HID access needs elevation (Windows 10 1903 and later),
// and an application that holds that right for its whole life is a large target.
// The broker is the small program that holds it instead: it listens on a local
// endpoint only one account can reach (see [github.com/go-authn/ownerlisten]),
// reads CTAP2 requests from that account, refuses everything its [Policy] does
// not name, and forwards the rest to the key.
//
// # Wire format
//
// A frame is a four-byte big-endian length followed by that many bytes. The
// length is at least 1 and at most [MaxFrame]; anything else closes the
// connection. A request payload is one CTAP2 command byte followed by the
// command's CBOR parameters (the bytes authenticatorXxx would receive after the
// command byte, CTAP 2.1 section 8.1). A response payload is one status byte
// followed by the command's response data (CTAP 2.1 section 8.1, response
// format). Statuses are the authenticator's, plus two the broker adds from the
// vendor range 0xF0-0xFF of CTAP 2.1 section 8.2: [StatusPolicy] when the policy
// refused the request and [StatusBroker] when the broker itself failed.
package fidobroker

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/go-authn/fido"
)

// MaxRequest is the longest request payload (command byte plus parameters).
// It is what a CTAPHID message can carry: the broker never accepts a request
// the key's transport could not deliver.
const MaxRequest = fido.MaxMessage

// MaxResponse is the longest response payload (status byte plus data).
const MaxResponse = fido.MaxMessage

// MaxFrame is the longest frame body either side accepts.
const MaxFrame = 8192

// The statuses the broker adds. CTAP 2.1 section 8.2 reserves 0xF0 to 0xFF for
// vendor use, and says platforms treat them as unknown errors, so a client that
// does not know them still fails closed.
const (
	// StatusPolicy: the request was refused by policy and never reached the key.
	// The data is a UTF-8 reason.
	StatusPolicy byte = 0xF0
	// StatusBroker: the broker could not talk to the key (none attached, the
	// device failed, the request timed out). The data is a UTF-8 reason.
	StatusBroker byte = 0xF1
)

// Errors a frame reader returns.
var (
	// ErrFrameSize means a frame announced a length of zero or more than
	// [MaxFrame].
	ErrFrameSize = errors.New("fidobroker: frame length out of range")
)

// WriteFrame writes one frame. A payload that is empty or longer than
// [MaxFrame] is a programming error and is refused before any byte is written.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > MaxFrame {
		return fmt.Errorf("%w: %d", ErrFrameSize, len(payload))
	}
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf, uint32(len(payload)))
	copy(buf[4:], payload)
	_, err := w.Write(buf)
	return err
}

// ReadFrame reads one frame of at most max bytes. The length is checked before
// any buffer is allocated, so a peer cannot make the reader allocate more than
// max.
func ReadFrame(r io.Reader, max int) ([]byte, error) {
	if max < 1 || max > MaxFrame {
		max = MaxFrame
	}
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || n > uint32(max) {
		return nil, fmt.Errorf("%w: %d", ErrFrameSize, n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return body, nil
}
