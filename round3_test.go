// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"strconv"
	"testing"
	"time"
)

// A harmless refusal on one connection must not hide a different refusal on
// another: the window is keyed on the command and a reason class, so each
// distinct refusal is written once per window.
func TestServerRefusalOfOneCommandDoesNotHideAnother(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	r := start(t, func(s *Server) { s.clock = clk.now })
	a, b := r.conn(t), r.conn(t)
	if st, _ := ask(t, a, CmdReset, nil); st != StatusPolicy {
		t.Fatalf("A Reset: %#x", st)
	}
	if st, _ := ask(t, b, CmdCredentialMgmt, nil); st != StatusPolicy {
		t.Fatalf("B CredentialManagement: %#x", st)
	}
	if got := countLines(r.logs, "authenticatorCredentialManagement"); got != 1 {
		t.Fatalf("B's refusal is in %d lines, want 1:\n%s", got, r.logs.joined())
	}
	if got := countLines(r.logs, "refused"); got != 2 {
		t.Fatalf("%d refused lines, want 2:\n%s", got, r.logs.joined())
	}
	// The same command refused again in the window is only counted.
	ask(t, b, CmdCredentialMgmt, nil)
	if got := countLines(r.logs, "authenticatorCredentialManagement"); got != 1 {
		t.Fatalf("a repeat was logged again:\n%s", r.logs.joined())
	}
}

// The same command refused for another reason class is another line: an
// unknown relying party is not hidden behind a malformed request.
func TestServerRefusalClassesAreSeparate(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	r := start(t, func(s *Server) { s.clock = clk.now })
	c := r.conn(t)
	ask(t, c, CmdGetAssertion, []byte{0xa0}) // malformed: no rp
	bad := gaReq()
	bad[1] = ct("not-allowed.example")
	ask(t, c, CmdGetAssertion, bad.enc()) // an rp that is not allow-listed
	if got := countLines(r.logs, "refused"); got != 2 {
		t.Fatalf("%d refused lines, want 2:\n%s", got, r.logs.joined())
	}
}

// What a client chooses (any command byte, any relying party) never grows the
// table past a number fixed in the code.
func TestServerRefusalKeysStayBounded(t *testing.T) {
	r := start(t, nil)
	c := r.conn(t)
	for cmd := 0; cmd < 256; cmd++ {
		ask(t, c, byte(cmd), nil)
	}
	for i := 0; i < 300; i++ {
		bad := gaReq()
		bad[1] = ct("rp" + strconv.Itoa(i) + ".example")
		ask(t, c, CmdGetAssertion, bad.enc())
	}
	r.srv.limMu.Lock()
	n := len(r.srv.limits)
	r.srv.limMu.Unlock()
	// 14 command keys (13 named, one "unknown") times 4 classes, plus the
	// shed line.
	if n > 14*4+1 {
		t.Fatalf("%d keys after a client sent 256 commands and 300 relying parties", n)
	}
	if k1, k2 := refusalKey(&PolicyError{Cmd: 0x77}), refusalKey(&PolicyError{Cmd: 0x78}); k1 != k2 {
		t.Fatalf("two unknown commands, two keys: %q %q", k1, k2)
	}
}
