// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"go/ast"
	"go/parser"
	"go/token"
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
	// 14 command keys (13 named, one "unknown") times the refuse call sites
	// of policy.go, plus the shed line. A refuseKind site adds a bounded set of
	// kinds instead of one key; TestRefuseKindSitesAreBounded holds each one to
	// its closed table, and this limit only guards the plain refuse sites.
	sites := refuseCallSites(t)
	if n > 14*sites+1 {
		t.Fatalf("%d keys after a client sent 256 commands and 300 relying parties (limit %d)", n, 14*sites+1)
	}
	k1, _ := refusalKey(&PolicyError{Cmd: 0x77, format: "x"})
	k2, _ := refusalKey(&PolicyError{Cmd: 0x78, format: "x"})
	if k1 != k2 {
		t.Fatalf("two unknown commands, two keys: %q %q", k1, k2)
	}
}

// Two refusals of one command for one reason but for different relying parties
// share one window: the second relying party is only counted. This is the
// price of a bound that a client cannot grow.
func TestServerRefusalSameReasonOtherRPIsOnlyCounted(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	r := start(t, func(s *Server) { s.clock = clk.now })
	c := r.conn(t)
	for _, rp := range []string{"one.example", "two.example"} {
		bad := gaReq()
		bad[1] = ct(rp)
		ask(t, c, CmdGetAssertion, bad.enc())
	}
	if got := countLines(r.logs, "refused"); got != 1 {
		t.Fatalf("%d refused lines, want 1:\n%s", got, r.logs.joined())
	}
	clk.t = clk.t.Add(2 * time.Minute)
	bad := gaReq()
	bad[1] = ct("three.example")
	ask(t, c, CmdGetAssertion, bad.enc())
	if got := countLines(r.logs, "1 similar lines suppressed"); got != 1 {
		t.Fatalf("no readable count line:\n%s", r.logs.joined())
	}
}

// constantString reports whether e is a string literal or a concatenation of
// string literals.
func constantString(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.BinaryExpr:
		return x.Op == token.ADD && constantString(x.X) && constantString(x.Y)
	}
	return false
}

// Every refuse call passes a constant string as its format: the limiter keys
// on it, so a computed format would let a client grow the table.
func refuseCallSites(t *testing.T) int {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "policy.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	ast.Inspect(f, func(x ast.Node) bool {
		call, ok := x.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "refuse" {
			return true
		}
		n++
		if len(call.Args) < 2 {
			t.Errorf("refuse call with %d arguments", len(call.Args))
			return true
		}
		if !constantString(call.Args[1]) {
			t.Errorf("refuse format is not a constant string at %v", call.Pos())
		}
		return true
	})
	if n == 0 {
		t.Fatal("no refuse call found")
	}
	return n
}
