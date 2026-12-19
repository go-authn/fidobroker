// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"

	"github.com/go-authn/fido"
)

// virtualChannel is the channel the broker "allocates" in its INIT reply. There
// is one client per connection, so it is a constant.
const virtualChannel uint32 = 0x0B0B0001

// CTAPHID error codes (CTAP 2.1, CTAPHID_ERROR) the virtual device sends.
const (
	hidErrInvalidCmd byte = 0x01
	hidErrInvalidLen byte = 0x03
	hidErrBusy       byte = 0x06
	hidErrOther      byte = 0x7F
)

// outQueue is how many reports a reply may queue: the largest message needs
// fewer than 140 reports.
const outQueue = 256

// Transport returns a [fido.Transport] backed by the broker: pass it to
// [fido.Open] and use the resulting key as if it were local.
//
// It is a virtual CTAPHID device. INIT, PING and WINK are answered locally, so
// the broker only ever sees CTAP2 commands; a CBOR message goes to the broker,
// and the broker's status and data come back as the CBOR reply. A policy refusal
// reaches the application as a *[fido.StatusError] with status [StatusPolicy];
// use [Client.Do] directly to read the reason. CTAPHID_MSG (CTAP1) is refused:
// the broker does not carry U2F.
//
// The transport owns the client: closing the key closes the connection.
func (c *Client) Transport() fido.Transport {
	t := &virtualHID{c: c, out: make(chan []byte, outQueue), done: make(chan struct{})}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	return t
}

type virtualHID struct {
	c *Client

	ctx    context.Context
	cancel context.CancelFunc
	out    chan []byte
	done   chan struct{}
	once   sync.Once

	mu   sync.Mutex // guards the fields below
	rc   *fido.Reassembler
	busy bool // a CBOR request is at the broker
}

// ErrTransportClosed is returned by Send and Receive after Close.
var ErrTransportClosed = errors.New("fidobroker: transport is closed")

func (t *virtualHID) Name() string { return "fidobroker " + t.c.name }

func (t *virtualHID) Close() error {
	t.once.Do(func() {
		close(t.done)
		t.cancel()
	})
	return t.c.Close()
}

func (t *virtualHID) Receive(ctx context.Context) ([]byte, error) {
	select {
	case r := <-t.out:
		return r, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.done:
		return nil, ErrTransportClosed
	}
}

// Send takes one host report.
func (t *virtualHID) Send(report []byte) error {
	select {
	case <-t.done:
		return ErrTransportClosed
	default:
	}
	if len(report) != fido.ReportSize {
		return fido.ErrShortPacket
	}
	ch := binary.BigEndian.Uint32(report[0:4])
	t.mu.Lock()
	if report[4]&0x80 != 0 {
		// An initialisation packet starts a message and drops any half-built one.
		t.rc = fido.NewReassembler(ch)
	}
	rc := t.rc
	t.mu.Unlock()
	if rc == nil {
		return nil // continuation with nothing to continue: dropped, as a key does
	}
	msg, done, err := rc.Feed(report)
	if err != nil || !done {
		// A continuation for another channel or out of order is dropped, as a
		// key does (CTAPHID_CANCEL): the host times out.
		return nil
	}
	t.mu.Lock()
	t.rc = nil
	t.mu.Unlock()
	t.dispatch(msg)
	return nil
}

// emit queues a reply message on the channel the host used.
func (t *virtualHID) emit(ch uint32, cmd byte, data []byte) {
	reports, err := fido.Split(ch, cmd, data)
	if err != nil {
		reports, _ = fido.Split(ch, fido.CmdError, []byte{hidErrOther})
	}
	for _, r := range reports {
		select {
		case t.out <- r:
		case <-t.done:
			return
		}
	}
}

func (t *virtualHID) fail(ch uint32, code byte) { t.emit(ch, fido.CmdError, []byte{code}) }

func (t *virtualHID) dispatch(m fido.Message) {
	switch m.Cmd {
	case fido.CmdInit:
		if m.Channel != fido.BroadcastChannel && m.Channel != virtualChannel {
			t.fail(m.Channel, hidErrInvalidCmd)
			return
		}
		if len(m.Data) != 8 {
			t.fail(m.Channel, hidErrInvalidLen)
			return
		}
		reply := make([]byte, 17)
		copy(reply, m.Data)
		binary.BigEndian.PutUint32(reply[8:], virtualChannel)
		reply[12] = 2 // CTAPHID protocol version
		reply[16] = byte(fido.CapCBOR | fido.CapNoMsg)
		t.emit(m.Channel, fido.CmdInit, reply)
	case fido.CmdPing:
		t.emit(m.Channel, fido.CmdPing, m.Data)
	case fido.CmdWink:
		t.emit(m.Channel, fido.CmdWink, nil)
	case fido.CmdCancel:
		// No reply is defined; the request, if any, ends with the broker's answer.
	case fido.CmdCBOR:
		t.forward(m)
	default:
		t.fail(m.Channel, hidErrInvalidCmd)
	}
}

// forward sends a CBOR message to the broker and queues its answer.
func (t *virtualHID) forward(m fido.Message) {
	if m.Channel != virtualChannel {
		t.fail(m.Channel, hidErrInvalidCmd)
		return
	}
	if len(m.Data) == 0 {
		t.fail(m.Channel, hidErrInvalidLen)
		return
	}
	t.mu.Lock()
	if t.busy {
		t.mu.Unlock()
		t.fail(m.Channel, hidErrBusy)
		return
	}
	t.busy = true
	t.mu.Unlock()
	go func() {
		out, err := t.c.Do(t.ctx, m.Data[0], m.Data[1:])
		var se *fido.StatusError
		var be *Error
		cmd, data := fido.CmdCBOR, []byte(nil)
		switch {
		case err == nil:
			data = append([]byte{byte(fido.StatusOK)}, out...)
		case errors.As(err, &se):
			data = []byte{byte(se.Status)}
		case errors.As(err, &be):
			data = []byte{be.Status}
		default:
			cmd, data = fido.CmdError, []byte{hidErrOther}
		}
		// Free the slot before the reply is visible: the host may send its next
		// request the moment it has read this one.
		t.mu.Lock()
		t.busy = false
		t.mu.Unlock()
		t.emit(m.Channel, cmd, data)
	}()
}
