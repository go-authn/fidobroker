// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/go-authn/fido"
)

// Defaults for the zero values of [Server] fields.
const (
	DefaultIdleTimeout    = 5 * time.Minute
	DefaultRequestTimeout = 2 * time.Minute
	DefaultMaxConns       = 16
	writeTimeout          = 30 * time.Second
	acceptBackoff         = 50 * time.Millisecond
)

// Server answers broker requests on connections already authenticated by the
// listener (use [github.com/go-authn/ownerlisten]).
type Server struct {
	// Policy decides every request. Required.
	Policy *Policy
	// Backend talks to the key. Required.
	Backend Backend
	// Logf, when not nil, receives one line per refusal and per failure.
	Logf func(format string, args ...any)
	// IdleTimeout closes a connection that sends no request for this long.
	IdleTimeout time.Duration
	// RequestTimeout bounds one request at the key (a touch can take a while).
	RequestTimeout time.Duration
	// MaxConns bounds the connections served at once; more wait in Accept.
	MaxConns int
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func orDefault(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// Serve accepts connections on l until it is closed, and returns nil then. It
// waits for the connections in flight before returning.
func (s *Server) Serve(l net.Listener) error {
	if s.Policy == nil || s.Backend == nil {
		return errors.New("fidobroker: Server needs a Policy and a Backend")
	}
	n := s.MaxConns
	if n <= 0 {
		n = DefaultMaxConns
	}
	sem := make(chan struct{}, n)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		live = map[net.Conn]struct{}{}
	)
	// Closing the listener ends the service: the connections still open are
	// closed too, so a client that sits idle cannot hold a shutdown for the
	// idle timeout.
	defer func() {
		mu.Lock()
		for c := range live {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	for {
		sem <- struct{}{}
		c, err := l.Accept()
		if err != nil {
			<-sem
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.logf("accept: %v", err)
			time.Sleep(acceptBackoff)
			continue
		}
		mu.Lock()
		live[c] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				mu.Lock()
				delete(live, c)
				mu.Unlock()
			}()
			s.handle(c)
		}()
	}
}

// reply writes one response frame.
func reply(c net.Conn, status byte, data []byte) error {
	c.SetWriteDeadline(time.Now().Add(writeTimeout))
	return WriteFrame(c, append([]byte{status}, data...))
}

// handle serves one connection until it closes or breaks the protocol.
func (s *Server) handle(c net.Conn) {
	defer c.Close()
	idle := orDefault(s.IdleTimeout, DefaultIdleTimeout)
	after := false
	for {
		c.SetReadDeadline(time.Now().Add(idle))
		req, err := ReadFrame(c, MaxRequest)
		if err != nil {
			return
		}
		c.SetReadDeadline(time.Time{})
		cmd, params := req[0], req[1:]
		if perr := s.Policy.Check(cmd, params, after); perr != nil {
			s.logf("refused: %v", perr)
			after = false
			if reply(c, StatusPolicy, []byte(perr.Error())) != nil {
				return
			}
			continue
		}
		status, data, alive := s.forward(c, cmd, params)
		after = status == byte(fido.StatusOK) && (cmd == CmdGetAssertion || cmd == CmdGetNextAssertion)
		if !alive || reply(c, status, data) != nil {
			return
		}
	}
}

// forward runs one allowed request at the backend. While it runs, a goroutine
// watches the connection: the protocol is strictly request then response, so
// anything the peer sends meanwhile, or a close, cancels the request (the user
// walked away) and alive comes back false.
func (s *Server) forward(c net.Conn, cmd byte, params []byte) (status byte, data []byte, alive bool) {
	ctx, cancel := context.WithTimeout(context.Background(), orDefault(s.RequestTimeout, DefaultRequestTimeout))
	defer cancel()
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		var one [1]byte
		if _, err := c.Read(one[:]); err == nil || !isTimeout(err) {
			cancel()
			return
		}
		// The read deadline fired: the request finished first.
		alive = true
	}()
	out, err := s.Backend.Do(ctx, cmd, params)
	// Stop the watcher. A deadline in the past unblocks its Read.
	c.SetReadDeadline(time.Unix(1, 0))
	<-gone
	c.SetReadDeadline(time.Time{})
	if !alive {
		return 0, nil, false
	}
	switch {
	case err == nil && len(out)+1 > MaxResponse:
		s.logf("%s: response of %d bytes exceeds the limit", CommandName(cmd), len(out))
		return StatusBroker, []byte("response too large"), true
	case err == nil:
		return byte(fido.StatusOK), out, true
	}
	var se *fido.StatusError
	if errors.As(err, &se) {
		return byte(se.Status), nil, true
	}
	s.logf("%s: %v", CommandName(cmd), err)
	return StatusBroker, []byte("authenticator unavailable"), true
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
