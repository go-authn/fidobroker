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
	// MaxConns bounds the connections served at once. Up to MaxConns more wait
	// accepted but unserved until a slot frees (they are closed at shutdown);
	// any further connection is closed at once. Accept never stops, so a full
	// house never delays a stop.
	MaxConns int

	// The key answers one request at a time, and GetNextAssertion continues
	// whatever the key last did: both live on the Server, not on a connection.
	initOnce sync.Once
	slot     chan struct{} // one token: whoever holds it owns the key
	ownerMu  sync.Mutex
	owner    net.Conn // the connection whose assertion series is open
}

func (s *Server) init() {
	s.initOnce.Do(func() { s.slot = make(chan struct{}, 1) })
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
	s.init()
	n := s.MaxConns
	if n <= 0 {
		n = DefaultMaxConns
	}
	sem := make(chan struct{}, n)
	queue := make(chan struct{}, n)
	stop := make(chan struct{})
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		live = map[net.Conn]struct{}{}
	)
	// Closing the listener ends the service: the connections still open are
	// closed too, so a client that sits idle cannot hold a shutdown for the
	// idle timeout.
	defer func() {
		close(stop)
		mu.Lock()
		for c := range live {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	// Accept is never blocked by a full house: a connection that finds every
	// slot busy waits in its own goroutine, up to n of them, and the rest are
	// shed. Accept therefore sees the listener close at once.
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.logf("accept: %v", err)
			time.Sleep(acceptBackoff)
			continue
		}
		select {
		case queue <- struct{}{}:
		default:
			s.logf("accept: %d connections waiting, one shed", n)
			c.Close()
			continue
		}
		mu.Lock()
		live[c] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				mu.Lock()
				delete(live, c)
				mu.Unlock()
			}()
			select {
			case sem <- struct{}{}:
				<-queue
				defer func() { <-sem }()
				s.handle(c)
			case <-stop:
				c.Close()
			}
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
	// A defect in the handling of one connection must not take the broker,
	// and with it every other client's access to the key, down. The
	// connection is closed and the panic is logged, never forwarded.
	defer func() {
		if r := recover(); r != nil {
			s.disown(c)
			s.logf("connection closed after a panic: %v", r)
		}
	}()
	idle := orDefault(s.IdleTimeout, DefaultIdleTimeout)
	for {
		c.SetReadDeadline(time.Now().Add(idle))
		req, err := ReadFrame(c, MaxRequest)
		if err != nil {
			return
		}
		c.SetReadDeadline(time.Time{})
		cmd, params := req[0], req[1:]
		// A first look, before the key is asked for: a request that is
		// refused whatever the key's state never waits for it. The answer
		// that counts is the one runOnKey gives under the key.
		after := s.owns(c)
		if perr := s.Policy.Check(cmd, params, after); perr != nil {
			s.logf("refused: %v", perr)
			s.disown(c)
			if reply(c, StatusPolicy, []byte(perr.Error())) != nil {
				return
			}
			continue
		}
		status, data, alive := s.forward(c, cmd, params)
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
	out, refusal, err := s.runOnKey(ctx, c, cmd, params)
	// Stop the watcher. A deadline in the past unblocks its Read.
	c.SetReadDeadline(time.Unix(1, 0))
	<-gone
	c.SetReadDeadline(time.Time{})
	if !alive {
		return 0, nil, false
	}
	if refusal != nil {
		s.logf("refused: %v", refusal)
		return StatusPolicy, []byte(refusal.Error()), true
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

// runOnKey takes the key, asks the policy and, if it agrees, runs the request.
// The policy's view of "a GetNextAssertion may follow" is the key's own state,
// so it is held here, under the key: it belongs to the connection whose
// assertion was the key's last answer, and any other request that reaches the
// key ends it. Waiting for the key honours ctx.
func (s *Server) runOnKey(ctx context.Context, c net.Conn, cmd byte, params []byte) (out []byte, refusal error, err error) {
	s.init()
	select {
	case s.slot <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, errors.New("waiting for the key: " + ctx.Err().Error())
	}
	defer func() { <-s.slot }()
	if perr := s.Policy.Check(cmd, params, s.owns(c)); perr != nil {
		// A refused request never reaches the key: only the refused
		// connection's own series is ended.
		s.disown(c)
		return nil, perr, nil
	}
	out, err = s.Backend.Do(ctx, cmd, params)
	s.setOwner(nil)
	if err == nil && (cmd == CmdGetAssertion || cmd == CmdGetNextAssertion) {
		s.setOwner(c)
	}
	return out, nil, err
}

// owns reports whether c's assertion was the key's last answer.
func (s *Server) owns(c net.Conn) bool {
	s.ownerMu.Lock()
	defer s.ownerMu.Unlock()
	return s.owner == c
}

// disown ends c's series, and only c's.
func (s *Server) disown(c net.Conn) {
	s.ownerMu.Lock()
	defer s.ownerMu.Unlock()
	if s.owner == c {
		s.owner = nil
	}
}

func (s *Server) setOwner(c net.Conn) {
	s.ownerMu.Lock()
	s.owner = c
	s.ownerMu.Unlock()
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
