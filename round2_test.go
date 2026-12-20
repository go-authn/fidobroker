// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// The series is ended before the key is asked, so that whatever the backend
// does (return, fail, panic) another connection's series is already gone.
func TestServerSeriesIsEndedBeforeTheKeyIsAsked(t *testing.T) {
	r := start(t, nil)
	a, b := r.conn(t), r.conn(t)
	ga := gaReq().enc()
	if st, _ := ask(t, a, CmdGetAssertion, ga); st != 0 {
		t.Fatalf("A GA: %#x", st)
	}
	var open bool
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		r.srv.ownerMu.Lock()
		open = r.srv.owner != nil
		r.srv.ownerMu.Unlock()
		return []byte{0xA0}, nil
	}
	if st, _ := ask(t, b, CmdGetInfo, nil); st != 0 {
		t.Fatalf("B GetInfo: %#x", st)
	}
	if open {
		t.Fatal("A's series was still open while the backend ran B's request")
	}
}

// A request that fails at the key still ended the series of the connection that
// held it.
func TestServerSeriesEndsWhenAnotherConnectionsRequestFails(t *testing.T) {
	r := start(t, nil)
	a, b := r.conn(t), r.conn(t)
	ga := gaReq().enc()
	if st, _ := ask(t, a, CmdGetAssertion, ga); st != 0 {
		t.Fatalf("A GA: %#x", st)
	}
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, errors.New("key unplugged")
	}
	if st, _ := ask(t, b, CmdGetAssertion, ga); st != StatusBroker {
		t.Fatalf("B GA: %#x, want the broker's failure status", st)
	}
	r.be.fn = nil
	before := r.be.count()
	if st, _ := ask(t, a, CmdGetNextAssertion, nil); st != StatusPolicy {
		t.Fatalf("A's GNA after B's failed request: %#x, want StatusPolicy", st)
	}
	if r.be.count() != before {
		t.Fatal("A's refused GNA reached the key")
	}
}

// A GetAssertion that fails leaves no series open for its own connection.
func TestServerFailedGetAssertionOpensNoSeries(t *testing.T) {
	r := start(t, nil)
	a := r.conn(t)
	r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, errors.New("key unplugged")
	}
	ask(t, a, CmdGetAssertion, gaReq().enc())
	r.be.fn = nil
	if st, _ := ask(t, a, CmdGetNextAssertion, nil); st != StatusPolicy {
		t.Fatalf("GNA after a failed GA: %#x, want StatusPolicy", st)
	}
}

// fakeClock is a clock the test moves by hand.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func countLines(l *logBuf, sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// A burst of surplus connections gives one line, then one summary with the
// count once the window has passed.
func TestServerShedLogIsBounded(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	r := start(t, func(s *Server) { s.MaxConns = 1; s.clock = clk.now })
	first := r.conn(t)
	ask(t, first, CmdGetInfo, nil)
	held := r.l.dial(time.Second)
	if held == nil {
		t.Fatal("the waiting connection was not accepted")
	}
	defer held.Close()
	const burst = 40
	for i := 0; i < burst; i++ {
		c := r.l.dial(time.Second)
		if c == nil {
			t.Fatal("a surplus connection was not accepted")
		}
		expectClosed(t, c)
		c.Close()
	}
	if got := countLines(r.logs, "shed"); got != 1 {
		t.Fatalf("%d lines for %d shed connections, want 1:\n%s", got, burst, r.logs.joined())
	}
	clk.advance(logWindow)
	c := r.l.dial(time.Second)
	if c == nil {
		t.Fatal("a surplus connection was not accepted")
	}
	expectClosed(t, c)
	c.Close()
	want := "suppressed"
	if countLines(r.logs, want) != 1 || !strings.Contains(r.logs.joined(), "39 ") {
		t.Fatalf("no summary of the %d suppressed lines:\n%s", burst-1, r.logs.joined())
	}
	if got := countLines(r.logs, "shed"); got != 3 { // first, summary, new window
		t.Fatalf("%d shed lines after the window, want 3:\n%s", got, r.logs.joined())
	}
}

// The same holds for refused requests, and what is still suppressed when the
// server stops is summarised then.
func TestServerRefusalLogIsBounded(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	r := start(t, func(s *Server) { s.clock = clk.now })
	c := r.conn(t)
	const burst = 50
	for i := 0; i < burst; i++ {
		if st, _ := ask(t, c, CmdReset, nil); st != StatusPolicy {
			t.Fatalf("Reset: %#x", st)
		}
	}
	if got := countLines(r.logs, "refused"); got != 1 {
		t.Fatalf("%d lines for %d refusals, want 1:\n%s", got, burst, r.logs.joined())
	}
	r.l.Close()
	select {
	case err := <-r.done:
		r.done <- err // the cleanup waits for it too
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	if !strings.Contains(r.logs.joined(), "49 ") || countLines(r.logs, "suppressed") != 1 {
		t.Fatalf("the shutdown did not summarise the suppressed lines:\n%s", r.logs.joined())
	}
}
