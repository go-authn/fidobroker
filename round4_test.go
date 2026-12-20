// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
	"time"
)

// Three ClientPIN subcommands the policy refuses are three different
// operations: each is written once, whichever connection sent it.
func TestServerRefusalOfDifferentSubCommandsAreSeparate(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	r := start(t, func(s *Server) { s.clock = clk.now })
	for _, sub := range []uint64{0x01, 0x04, 0x03} { // getPinRetries, changePIN, setPIN
		c := r.conn(t)
		if st, _ := ask(t, c, CmdClientPIN, req{1: cu(2), 2: cu(sub)}.enc()); st != StatusPolicy {
			t.Fatalf("subCommand %#x: status %#x", sub, st)
		}
	}
	if got := countLines(r.logs, "refused"); got != 3 {
		t.Fatalf("%d refused lines for 3 subcommands, want 3:\n%s", got, r.logs.joined())
	}
}

// A decoder refusal has several reasons; each is written once.
func TestServerRefusalOfDifferentDecodeErrorsAreSeparate(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	r := start(t, func(s *Server) { s.clock = clk.now })
	for _, p := range [][]byte{
		{0xa1, 0x01},                   // truncated
		{0xa2, 0x01, 0x01, 0x01, 0x02}, // duplicate map key
		{0xa0, 0x00},                   // bytes after the item
	} {
		c := r.conn(t)
		if st, _ := ask(t, c, CmdGetAssertion, p); st != StatusPolicy {
			t.Fatalf("% x: status %#x", p, st)
		}
	}
	if got := countLines(r.logs, "refused"); got != 3 {
		t.Fatalf("%d refused lines for 3 decode errors, want 3:\n%s", got, r.logs.joined())
	}
}

// What a client picks from an open domain is one bucket: a thousand unknown
// subcommands, parameter keys or permission masks add one key each, not a
// thousand.
func TestServerRefusalKeysDoNotFollowRequestValues(t *testing.T) {
	r := start(t, nil)
	c := r.conn(t)
	ask(t, c, CmdClientPIN, req{1: cu(2), 2: cu(0x09)}.enc())
	keys := func() int {
		r.srv.limMu.Lock()
		defer r.srv.limMu.Unlock()
		return len(r.srv.limits)
	}
	before := keys()
	for sub := uint64(0x0a); sub < 0x0a+500; sub++ {
		ask(t, c, CmdClientPIN, req{1: cu(2), 2: cu(sub)}.enc())
	}
	for k := uint64(0x10); k < 0x10+300; k++ {
		ask(t, c, CmdGetAssertion, req{k: cu(1)}.enc())
		ask(t, c, CmdClientPIN, req{1: cu(2), 2: cu(2), k: cu(1)}.enc())
	}
	for perms := uint64(0x40); perms < 0x40+300; perms++ {
		p := pinTokenReq()
		p[cpPermissions] = cu(perms)
		ask(t, c, CmdClientPIN, p.enc())
	}
	// "other" subcommand is already in; the three families add one bucket each.
	if got := keys() - before; got > 3 {
		t.Fatalf("1100 distinct request values added %d keys, want at most 3", got)
	}
}

// The table of names covers the specification's subcommands and folds the rest.
func TestSubNameAndSmall(t *testing.T) {
	seen := map[string]bool{}
	for v := uint64(0); v < 0x100; v++ {
		seen[subName(v)] = true
	}
	if len(seen) != 9 || subName(0x04) != "changePIN" || subName(0x03) != "setPIN" || subName(0) != "other" {
		t.Fatalf("subName: %v", seen)
	}
	if small(0x0f, 0x10) != "0x0f" || small(0x10, 0x10) != "other" || small(1<<63, 0x10) != "other" {
		t.Fatal("small")
	}
}

// errKind returns a name from a closed set, never the error's text.
func TestErrKindIsClosed(t *testing.T) {
	if k := errKind(bad("truncated")); k != "cbor: truncated" {
		t.Fatalf("%q", k)
	}
	if k := errKind(errProtocol); k != "protocol" {
		t.Fatalf("%q", k)
	}
	if k := errKind(errCustom("client says hi")); k != "other" {
		t.Fatalf("%q", k)
	}
	// Every bad call passes a constant string: the reasons are a closed set.
	f, err := parser.ParseFile(token.NewFileSet(), "cbor.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	ast.Inspect(f, func(x ast.Node) bool {
		call, ok := x.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "bad" {
			return true
		}
		n++
		if len(call.Args) != 1 || !constantString(call.Args[0]) {
			t.Errorf("bad is not given a constant string at %v", call.Pos())
		}
		return true
	})
	if n == 0 {
		t.Fatal("no bad call found")
	}
}

// Every refuseKind call of policy.go: its kind argument is a call to small or
// subName (the closed tables), and its number is the number of sites the
// behavioural test below drives. A new site fails here until it is added there.
const refuseKindSites = 5

func TestRefuseKindCallsUseClosedTables(t *testing.T) {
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
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "refuseKind" {
			return true
		}
		n++
		if len(call.Args) < 4 {
			t.Errorf("refuseKind call with %d arguments", len(call.Args))
			return true
		}
		if !constantString(call.Args[2]) {
			t.Errorf("refuseKind format is not a constant string at %v", call.Pos())
		}
		kc, ok := call.Args[1].(*ast.CallExpr)
		id, isID := ast.Expr(nil), false
		if ok {
			id, isID = kc.Fun.(*ast.Ident)
		}
		if !isID || (id.(*ast.Ident).Name != "small" && id.(*ast.Ident).Name != "subName") {
			t.Errorf("refuseKind kind is not small(...) or subName(...) at %v: the key would follow the request", call.Pos())
		}
		return true
	})
	if n != refuseKindSites {
		t.Fatalf("%d refuseKind calls, the behavioural test drives %d: add the new site to TestRefuseKindSitesAreBounded", n, refuseKindSites)
	}
}

// Each refuseKind site, driven with thousands of distinct request values, makes
// one key past its small domain.
func TestRefuseKindSitesAreBounded(t *testing.T) {
	p := testPolicy(t)
	sites := []struct {
		name string
		cmd  byte
		make func(v uint64) []byte
	}{
		{"getKeyAgreement carries key", CmdClientPIN, func(v uint64) []byte { r := pinKeyAgree(); r[v] = cu(1); return r.enc() }},
		{"UvWithPermissions carries key", CmdClientPIN, func(v uint64) []byte { r := pinTokenReq(); r[v] = cu(1); return r.enc() }},
		{"permissions", CmdClientPIN, func(v uint64) []byte { r := pinTokenReq(); r[cpPermissions] = cu(v); return r.enc() }},
		{"subCommand", CmdClientPIN, func(v uint64) []byte { return req{1: cu(2), 2: cu(v)}.enc() }},
		{"onlyKeys", CmdGetAssertion, func(v uint64) []byte { r := gaReq(); r[v] = cu(1); return r.enc() }},
	}
	if len(sites) != refuseKindSites {
		t.Fatalf("%d sites driven, %d refuseKind calls", len(sites), refuseKindSites)
	}
	for _, s := range sites {
		keys := map[string]bool{}
		for _, base := range []uint64{0x100, 1 << 40, ^uint64(0) - 3000} {
			for v := base; v < base+1000; v++ {
				err := p.Check(s.cmd, s.make(v), false)
				if err == nil {
					t.Fatalf("%s: value %#x is not refused", s.name, v)
				}
				k, _ := refusalKey(err)
				keys[k] = true
			}
		}
		if len(keys) != 1 {
			t.Errorf("%s: 3000 distinct values made %d keys, want 1", s.name, len(keys))
		}
	}
}

// An error that is not a refusal gets one key and a plain label, and does not
// panic the limiter.
func TestRefusalKeyOfAnotherError(t *testing.T) {
	k, label := refusalKey(errCustom("not a refusal"))
	if k != "refused/other" || label != "refused" {
		t.Fatalf("%q %q", k, label)
	}
	k, label = refusalKey(&PolicyError{Cmd: CmdClientPIN, format: "f", kind: "setPIN"})
	if k != "refused/authenticatorClientPIN/f/setPIN" || label != "refused authenticatorClientPIN" {
		t.Fatalf("%q %q", k, label)
	}
}

type errCustom string

func (e errCustom) Error() string { return string(e) }
