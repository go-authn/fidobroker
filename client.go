// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/go-authn/fido"
	"github.com/go-authn/ownerlisten"
)

// Error is a response the broker itself produced: a policy refusal
// ([StatusPolicy]) or a broker fault ([StatusBroker]).
type Error struct {
	Status byte
	Reason string
}

func (e *Error) Error() string {
	switch e.Status {
	case StatusPolicy:
		return "fidobroker: refused: " + e.Reason
	case StatusBroker:
		return "fidobroker: broker failure: " + e.Reason
	}
	return fmt.Sprintf("fidobroker: status 0x%02x: %s", e.Status, e.Reason)
}

// Is makes errors.Is(err, ErrPolicy) true for a policy refusal.
func (e *Error) Is(target error) bool { return target == ErrPolicy && e.Status == StatusPolicy }

// ErrClosed is returned by a [Client] that was closed or lost its connection.
var ErrClosed = errors.New("fidobroker: client is closed")

// Client is a connection to a broker. It is safe for concurrent use; requests
// are sent one at a time, as the protocol is strictly request then response.
type Client struct {
	name string

	mu     sync.Mutex // one request at a time
	conn   net.Conn
	closed atomic.Bool
}

// Dial connects to the broker listening at addr (see [ownerlisten.Dial]).
func Dial(ctx context.Context, addr string) (*Client, error) {
	c, err := ownerlisten.Dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	return NewClient(c, addr), nil
}

// NewClient wraps an already connected conn. name is how the broker is called
// in error messages.
func NewClient(conn net.Conn, name string) *Client {
	return &Client{conn: conn, name: name}
}

// Close closes the connection. It also cancels a request in flight at the key.
func (c *Client) Close() error {
	// Not under mu: a request waiting for a touch holds it, and closing the
	// connection is what ends that wait.
	c.closed.Store(true)
	return c.conn.Close()
}

// Do sends one CTAP2 command and returns the response data. An authenticator
// error is a *[fido.StatusError]; a policy refusal or a broker fault is an
// *[Error]. When ctx ends first the connection is closed (the broker then
// cancels the request) and the client cannot be used again.
func (c *Client) Do(ctx context.Context, cmd byte, params []byte) ([]byte, error) {
	if len(params)+1 > MaxRequest {
		return nil, fmt.Errorf("%w: request of %d bytes", ErrFrameSize, len(params)+1)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return nil, ErrClosed
	}
	stop := context.AfterFunc(ctx, func() { c.conn.Close() })
	resp, err := c.exchange(cmd, params)
	if !stop() {
		// ctx ended: AfterFunc ran or is running, the connection is gone.
		c.closed.Store(true)
		return nil, ctx.Err()
	}
	if err != nil {
		c.closed.Store(true)
		c.conn.Close()
		return nil, fmt.Errorf("fidobroker: %s: %w", c.name, err)
	}
	status, data := resp[0], resp[1:]
	switch status {
	case 0:
		return data, nil
	case StatusPolicy, StatusBroker:
		return nil, &Error{Status: status, Reason: string(data)}
	}
	return nil, &fido.StatusError{Key: c.name, Status: fido.Status(status)}
}

// exchange writes the request frame and reads the response frame.
func (c *Client) exchange(cmd byte, params []byte) ([]byte, error) {
	if err := WriteFrame(c.conn, append([]byte{cmd}, params...)); err != nil {
		return nil, err
	}
	return ReadFrame(c.conn, MaxResponse)
}
