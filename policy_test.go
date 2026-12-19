// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"errors"
	"strings"
	"testing"
)

const rp = "example.org"

func testPolicy(t testing.TB) *Policy {
	t.Helper()
	p, err := NewPolicy(rp, "login.example.net")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type req map[uint64][]byte

// with returns a copy of r with key k set to v (nil v deletes it).
func (r req) with(k uint64, v []byte) req {
	out := req{}
	for kk, vv := range r {
		out[kk] = vv
	}
	if v == nil {
		delete(out, k)
	} else {
		out[k] = v
	}
	return out
}

func (r req) enc() []byte { return cmapU(r) }

func mcReq() req {
	return req{
		1: cb(fill(32, 1)),
		2: cmapT(ct("id"), ct(rp), ct("name"), ct("Example")),
		3: cmapT(ct("id"), cb([]byte{1}), ct("name"), ct("alice")),
		4: carr(cmapT(ct("alg"), cu(7), ct("type"), ct("public-key"))),
		7: cmapT(ct("rk"), ctrue, ct("up"), ctrue),
		8: cb(fill(32, 2)),
		9: cu(2),
	}
}

func gaReq() req {
	return req{
		1: ct(rp),
		2: cb(fill(32, 1)),
		3: carr(cmapT(ct("id"), cb([]byte{9}), ct("type"), ct("public-key"))),
		5: cmapT(ct("up"), ctrue),
		6: cb(fill(32, 2)),
		7: cu(1),
	}
}

func pinKeyAgree() req { return req{1: cu(2), 2: cu(2)} }

func pinTokenReq() req {
	return req{
		1:  cu(2),
		2:  cu(6),
		3:  cmapU(req{1: cu(2), 3: cu(0xff), 0x20: cb(fill(32, 3)), 0x21: cb(fill(32, 4))}),
		9:  cu(3),
		10: ct(rp),
	}
}

func TestPolicyAllows(t *testing.T) {
	p := testPolicy(t)
	allow := []struct {
		name   string
		cmd    byte
		params []byte
		after  bool
	}{
		{"MakeCredential", CmdMakeCredential, mcReq().enc(), false},
		{"MakeCredential, second RP", CmdMakeCredential, mcReq().with(2, cmapT(ct("id"), ct("login.example.net"))).enc(), false},
		{"MakeCredential, protocol 1", CmdMakeCredential, mcReq().with(9, cu(1)).enc(), false},
		{"MakeCredential, 16-byte param", CmdMakeCredential, mcReq().with(8, cb(fill(16, 2))).enc(), false},
		{"MakeCredential, no options", CmdMakeCredential, mcReq().with(7, nil).enc(), false},
		{"MakeCredential, up absent", CmdMakeCredential, mcReq().with(7, cmapT(ct("rk"), cfalse)).enc(), false},
		{"MakeCredential, minimal", CmdMakeCredential, req{2: cmapT(ct("id"), ct(rp)), 8: cb(fill(16, 2)), 9: cu(1)}.enc(), false},
		{"GetAssertion", CmdGetAssertion, gaReq().enc(), false},
		{"GetAssertion, no options", CmdGetAssertion, gaReq().with(5, nil).enc(), false},
		{"GetAssertion, 32-byte param", CmdGetAssertion, gaReq().with(6, cb(fill(32, 5))).enc(), false},
		{"GetNextAssertion after one", CmdGetNextAssertion, nil, true},
		{"GetInfo", CmdGetInfo, nil, false},
		{"Selection", CmdSelection, nil, false},
		{"getKeyAgreement", CmdClientPIN, pinKeyAgree().enc(), false},
		{"getKeyAgreement, protocol 1", CmdClientPIN, pinKeyAgree().with(1, cu(1)).enc(), false},
		{"token for mc", CmdClientPIN, pinTokenReq().with(9, cu(1)).enc(), false},
		{"token for ga", CmdClientPIN, pinTokenReq().with(9, cu(2)).enc(), false},
		{"token for mc and ga", CmdClientPIN, pinTokenReq().enc(), false},
	}
	for _, c := range allow {
		if err := p.Check(c.cmd, c.params, c.after); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestPolicyRefuses(t *testing.T) {
	p := testPolicy(t)
	longID := strings.Repeat("a", 300)
	deny := []struct {
		name   string
		cmd    byte
		params []byte
		after  bool
		why    string // a word the reason must contain
	}{
		// MakeCredential
		{"mc: empty", CmdMakeCredential, nil, false, "truncated"},
		{"mc: not a map", CmdMakeCredential, carr(cu(1)), false, "not a map"},
		{"mc: bad cbor", CmdMakeCredential, []byte{0xa1, 0x02}, false, "CBOR"},
		{"mc: non-canonical key", CmdMakeCredential, cat([]byte{0xa1, 0x18, 0x02}, cu(0)), false, "shortest"},
		{"mc: text key", CmdMakeCredential, cmapT(ct("rp"), cu(1)), false, "unsigned"},
		{"mc: no rp", CmdMakeCredential, mcReq().with(2, nil).enc(), false, "no rp"},
		{"mc: rp not a map", CmdMakeCredential, mcReq().with(2, ct(rp)).enc(), false, "rp:"},
		{"mc: rp has no id", CmdMakeCredential, mcReq().with(2, cmapT(ct("name"), ct("x"))).enc(), false, "no rp.id"},
		{"mc: rp.id not text", CmdMakeCredential, mcReq().with(2, cmapT(ct("id"), cu(1))).enc(), false, "not a text"},
		{"mc: rp.id unlisted", CmdMakeCredential, mcReq().with(2, cmapT(ct("id"), ct("evil.example.com"))).enc(), false, "allow-listed"},
		{"mc: rp.id other case", CmdMakeCredential, mcReq().with(2, cmapT(ct("id"), ct("Example.org"))).enc(), false, "allow-listed"},
		{"mc: rp.id suffix", CmdMakeCredential, mcReq().with(2, cmapT(ct("id"), ct("a.example.org"))).enc(), false, "allow-listed"},
		{"mc: rp.id prefix", CmdMakeCredential, mcReq().with(2, cmapT(ct("id"), ct("example.or"))).enc(), false, "allow-listed"},
		{"mc: rp.id very long", CmdMakeCredential, mcReq().with(2, cmapT(ct("id"), ct(longID))).enc(), false, "allow-listed"},
		{"mc: rp.id empty", CmdMakeCredential, mcReq().with(2, cmapT(ct("id"), ct(""))).enc(), false, "allow-listed"},
		{"mc: enterprise attestation", CmdMakeCredential, mcReq().with(0x0A, cu(1)).enc(), false, "0x0a"},
		{"mc: key 0x0b", CmdMakeCredential, mcReq().with(0x0B, cu(1)).enc(), false, "0x0b"},
		{"mc: key 0", CmdMakeCredential, mcReq().with(0, cu(1)).enc(), false, "0x0"},
		{"mc: up false", CmdMakeCredential, mcReq().with(7, cmapT(ct("up"), cfalse)).enc(), false, "up"},
		{"mc: up not a bool", CmdMakeCredential, mcReq().with(7, cmapT(ct("up"), cu(1))).enc(), false, "up"},
		{"mc: options not a map", CmdMakeCredential, mcReq().with(7, cu(1)).enc(), false, "options"},
		{"mc: no pinUvAuthParam", CmdMakeCredential, mcReq().with(8, nil).enc(), false, "user verification is required"},
		{"mc: param 15 bytes", CmdMakeCredential, mcReq().with(8, cb(fill(15, 1))).enc(), false, "16 to 32"},
		{"mc: param 33 bytes", CmdMakeCredential, mcReq().with(8, cb(fill(33, 1))).enc(), false, "16 to 32"},
		{"mc: param empty", CmdMakeCredential, mcReq().with(8, cb(nil)).enc(), false, "16 to 32"},
		{"mc: param is text", CmdMakeCredential, mcReq().with(8, ct(strings.Repeat("a", 20))).enc(), false, "16 to 32"},
		{"mc: no protocol", CmdMakeCredential, mcReq().with(9, nil).enc(), false, "must be 1 or 2"},
		{"mc: protocol 0", CmdMakeCredential, mcReq().with(9, cu(0)).enc(), false, "must be 1 or 2"},
		{"mc: protocol 3", CmdMakeCredential, mcReq().with(9, cu(3)).enc(), false, "must be 1 or 2"},
		{"mc: protocol text", CmdMakeCredential, mcReq().with(9, ct("2")).enc(), false, "must be 1 or 2"},
		// GetAssertion
		{"ga: empty", CmdGetAssertion, nil, false, "truncated"},
		{"ga: bad cbor", CmdGetAssertion, []byte{0xa1}, false, "CBOR"},
		{"ga: no rpId", CmdGetAssertion, gaReq().with(1, nil).enc(), false, "no rpId"},
		{"ga: rpId not text", CmdGetAssertion, gaReq().with(1, cu(1)).enc(), false, "not a text"},
		{"ga: rpId unlisted", CmdGetAssertion, gaReq().with(1, ct("evil.example.com")).enc(), false, "allow-listed"},
		{"ga: key 0", CmdGetAssertion, gaReq().with(0, cu(1)).enc(), false, "0x0"},
		{"ga: key 8", CmdGetAssertion, gaReq().with(8, cu(1)).enc(), false, "0x08"},
		{"ga: up false", CmdGetAssertion, gaReq().with(5, cmapT(ct("up"), cfalse)).enc(), false, "up"},
		{"ga: no pinUvAuthParam", CmdGetAssertion, gaReq().with(6, nil).enc(), false, "user verification is required"},
		{"ga: param 15 bytes", CmdGetAssertion, gaReq().with(6, cb(fill(15, 1))).enc(), false, "16 to 32"},
		{"ga: param 33 bytes", CmdGetAssertion, gaReq().with(6, cb(fill(33, 1))).enc(), false, "16 to 32"},
		{"ga: protocol 0", CmdGetAssertion, gaReq().with(7, cu(0)).enc(), false, "must be 1 or 2"},
		{"ga: protocol 3", CmdGetAssertion, gaReq().with(7, cu(3)).enc(), false, "must be 1 or 2"},
		{"ga: no protocol", CmdGetAssertion, gaReq().with(7, nil).enc(), false, "must be 1 or 2"},
		// GetNextAssertion, GetInfo, Selection
		{"gna: nothing in progress", CmdGetNextAssertion, nil, false, "in progress"},
		{"gna: with params", CmdGetNextAssertion, cmapU(req{}), true, "no parameters"},
		{"getinfo: with params", CmdGetInfo, cmapU(req{}), false, "no parameters"},
		{"selection: with params", CmdSelection, []byte{0}, false, "no parameters"},
		// ClientPIN
		{"pin: empty", CmdClientPIN, nil, false, "truncated"},
		{"pin: no subCommand", CmdClientPIN, req{1: cu(2)}.enc(), false, "no subCommand"},
		{"pin: subCommand text", CmdClientPIN, req{1: cu(2), 2: ct("x")}.enc(), false, "no subCommand"},
		{"pin: getKeyAgreement with key 3", CmdClientPIN, pinKeyAgree().with(3, cmapU(req{})).enc(), false, "carries key 0x03"},
		{"pin: getKeyAgreement with key 4", CmdClientPIN, pinKeyAgree().with(4, cb(fill(16, 1))).enc(), false, "carries key 0x04"},
		{"pin: getKeyAgreement no protocol", CmdClientPIN, req{2: cu(2)}.enc(), false, "must be 1 or 2"},
		{"pin: getKeyAgreement protocol 0", CmdClientPIN, pinKeyAgree().with(1, cu(0)).enc(), false, "must be 1 or 2"},
		{"pin: getKeyAgreement protocol 3", CmdClientPIN, pinKeyAgree().with(1, cu(3)).enc(), false, "must be 1 or 2"},
		{"pin: token key 4 (pinUvAuthParam)", CmdClientPIN, pinTokenReq().with(4, cb(fill(16, 1))).enc(), false, "carries key 0x04"},
		{"pin: token key 5 (newPinEnc)", CmdClientPIN, pinTokenReq().with(5, cb(fill(64, 1))).enc(), false, "carries key 0x05"},
		{"pin: token key 6 (pinHashEnc)", CmdClientPIN, pinTokenReq().with(6, cb(fill(16, 1))).enc(), false, "carries key 0x06"},
		{"pin: token key 8", CmdClientPIN, pinTokenReq().with(8, cu(1)).enc(), false, "carries key 0x08"},
		{"pin: token key 11", CmdClientPIN, pinTokenReq().with(11, cu(1)).enc(), false, "carries key 0x0b"},
		{"pin: token no protocol", CmdClientPIN, pinTokenReq().with(1, nil).enc(), false, "must be 1 or 2"},
		{"pin: token protocol 3", CmdClientPIN, pinTokenReq().with(1, cu(3)).enc(), false, "must be 1 or 2"},
		{"pin: token no keyAgreement", CmdClientPIN, pinTokenReq().with(3, nil).enc(), false, "keyAgreement"},
		{"pin: token no permissions", CmdClientPIN, pinTokenReq().with(9, nil).enc(), false, "no permissions"},
		{"pin: token permissions text", CmdClientPIN, pinTokenReq().with(9, ct("mc")).enc(), false, "no permissions"},
		{"pin: token permissions 0", CmdClientPIN, pinTokenReq().with(9, cu(0)).enc(), false, "permissions"},
		{"pin: token cm", CmdClientPIN, pinTokenReq().with(9, cu(0x04)).enc(), false, "permissions"},
		{"pin: token mc+cm", CmdClientPIN, pinTokenReq().with(9, cu(0x05)).enc(), false, "permissions"},
		{"pin: token ga+be", CmdClientPIN, pinTokenReq().with(9, cu(0x0A)).enc(), false, "permissions"},
		{"pin: token lbw", CmdClientPIN, pinTokenReq().with(9, cu(0x10)).enc(), false, "permissions"},
		{"pin: token acfg", CmdClientPIN, pinTokenReq().with(9, cu(0x20)).enc(), false, "permissions"},
		{"pin: token everything", CmdClientPIN, pinTokenReq().with(9, cu(0x3F)).enc(), false, "permissions"},
		{"pin: token high bit", CmdClientPIN, pinTokenReq().with(9, cu(0x103)).enc(), false, "permissions"},
		{"pin: token no rpId", CmdClientPIN, pinTokenReq().with(10, nil).enc(), false, "no rpId"},
		{"pin: token rpId unlisted", CmdClientPIN, pinTokenReq().with(10, ct("evil.example.com")).enc(), false, "allow-listed"},
		{"pin: token rpId not text", CmdClientPIN, pinTokenReq().with(10, cu(1)).enc(), false, "not a text"},
	}
	for _, c := range deny {
		err := p.Check(c.cmd, c.params, c.after)
		if err == nil {
			t.Errorf("%s: allowed", c.name)
			continue
		}
		var pe *PolicyError
		if !errors.As(err, &pe) || !errors.Is(err, ErrPolicy) {
			t.Errorf("%s: %v is not a PolicyError", c.name, err)
			continue
		}
		if pe.Cmd != c.cmd {
			t.Errorf("%s: error names command %#x", c.name, pe.Cmd)
		}
		if !strings.Contains(pe.Reason, c.why) {
			t.Errorf("%s: reason %q lacks %q", c.name, pe.Reason, c.why)
		}
	}
}

func TestPolicyRefusesEveryOtherSubCommand(t *testing.T) {
	p := testPolicy(t)
	for sub := uint64(0); sub < 0x20; sub++ {
		if sub == 2 || sub == 6 {
			continue
		}
		r := pinTokenReq().with(2, cu(sub))
		if err := p.Check(CmdClientPIN, r.enc(), false); err == nil {
			t.Errorf("subCommand %#x allowed", sub)
		} else if !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("subCommand %#x: %v", sub, err)
		}
	}
	// getPinToken (0x05) and 0x09 are named in the brief; check them by hand too.
	for _, sub := range []uint64{0x05, 0x09, 0xff, 1 << 40} {
		r := req{1: cu(2), 2: cu(sub), 6: cb(fill(16, 1))}
		if err := p.Check(CmdClientPIN, r.enc(), false); err == nil {
			t.Errorf("subCommand %#x allowed", sub)
		}
	}
}

func TestPolicyRefusesEveryOtherCommand(t *testing.T) {
	p := testPolicy(t)
	allowed := map[byte]bool{
		CmdMakeCredential: true, CmdGetAssertion: true, CmdGetInfo: true, CmdClientPIN: true,
		CmdGetNextAssertion: true, CmdSelection: true,
	}
	bodies := [][]byte{nil, cmapU(req{}), mcReq().enc(), gaReq().enc(), pinTokenReq().enc()}
	for cmd := 0; cmd < 256; cmd++ {
		if allowed[byte(cmd)] {
			continue
		}
		for _, b := range bodies {
			for _, after := range []bool{false, true} {
				err := p.Check(byte(cmd), b, after)
				if err == nil {
					t.Fatalf("command %#x allowed", cmd)
				}
				if !errors.Is(err, ErrPolicy) {
					t.Fatalf("command %#x: %v", cmd, err)
				}
			}
		}
	}
	for _, cmd := range []byte{CmdReset, CmdBioEnrollment, CmdCredentialMgmt, CmdLargeBlobs, CmdConfig, CmdBioEnrollmentPre, CmdCredentialMgmtPre} {
		err := p.Check(cmd, nil, true)
		if err == nil || !strings.Contains(err.Error(), "not an allowed command") {
			t.Errorf("%s: %v", CommandName(cmd), err)
		}
	}
}

func TestPolicyDefaultDenyWithoutRPs(t *testing.T) {
	p, err := NewPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Check(CmdGetInfo, nil, false); err != nil {
		t.Errorf("GetInfo: %v", err)
	}
	if err := p.Check(CmdSelection, nil, false); err != nil {
		t.Errorf("Selection: %v", err)
	}
	if err := p.Check(CmdMakeCredential, mcReq().enc(), false); err == nil {
		t.Error("MakeCredential allowed with an empty allow-list")
	}
	if err := p.Check(CmdGetAssertion, gaReq().enc(), false); err == nil {
		t.Error("GetAssertion allowed with an empty allow-list")
	}
	if err := p.Check(CmdClientPIN, pinTokenReq().enc(), false); err == nil {
		t.Error("token allowed with an empty allow-list")
	}
}

func TestPolicyRequestSizeLimit(t *testing.T) {
	p := testPolicy(t)
	// A valid MakeCredential padded through excludeList (key 5) to an exact size.
	pad := func(total int) []byte {
		base := mcReq()
		n := total - len(base.enc()) - 1 - 5 // key byte + a 5-byte string header
		for ; ; n++ {
			b := base.with(5, cb(fill(n, 0))).enc()
			if len(b) >= total {
				return b
			}
		}
	}
	atLimit := pad(MaxRequest - 1) // params; plus the command byte = MaxRequest
	if len(atLimit)+1 != MaxRequest {
		t.Fatalf("test construction: %d", len(atLimit)+1)
	}
	if err := p.Check(CmdMakeCredential, atLimit, false); err != nil {
		t.Errorf("a request of exactly MaxRequest bytes was refused: %v", err)
	}
	over := append(atLimit[:len(atLimit):len(atLimit)], 0)
	err := p.Check(CmdMakeCredential, over, false)
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("one byte over: %v", err)
	}
}

func TestPolicyDoesNotModifyParams(t *testing.T) {
	p := testPolicy(t)
	b := mcReq().enc()
	c := append([]byte(nil), b...)
	if err := p.Check(CmdMakeCredential, b, false); err != nil {
		t.Fatal(err)
	}
	if string(b) != string(c) {
		t.Error("Check changed its input")
	}
}

func TestNewPolicyValidation(t *testing.T) {
	for _, id := range []string{"", strings.Repeat("a", 256), "\xff\xfe", "*.example.org", "exam?le.org", "*"} {
		if _, err := NewPolicy(id); err == nil {
			t.Errorf("%q accepted", id)
		}
	}
	if _, err := NewPolicy(rp, ""); err == nil {
		t.Error("an empty ID after a good one was accepted")
	}
	if _, err := NewPolicy(strings.Repeat("a", 255)); err != nil {
		t.Errorf("255 bytes: %v", err)
	}
	if _, err := NewPolicy("exämple.org"); err != nil {
		t.Errorf("a UTF-8 ID was refused: %v", err)
	}
}

func TestCommandNames(t *testing.T) {
	names := map[byte]string{
		CmdMakeCredential:    "authenticatorMakeCredential",
		CmdGetAssertion:      "authenticatorGetAssertion",
		CmdGetInfo:           "authenticatorGetInfo",
		CmdClientPIN:         "authenticatorClientPIN",
		CmdReset:             "authenticatorReset",
		CmdGetNextAssertion:  "authenticatorGetNextAssertion",
		CmdBioEnrollment:     "authenticatorBioEnrollment",
		CmdCredentialMgmt:    "authenticatorCredentialManagement",
		CmdSelection:         "authenticatorSelection",
		CmdLargeBlobs:        "authenticatorLargeBlobs",
		CmdConfig:            "authenticatorConfig",
		CmdBioEnrollmentPre:  "prototype authenticatorBioEnrollment",
		CmdCredentialMgmtPre: "prototype authenticatorCredentialManagement",
		0x7e:                 "command 0x7e",
		0x00:                 "command 0x00",
	}
	for cmd, want := range names {
		if got := CommandName(cmd); got != want {
			t.Errorf("%#x: %q, want %q", cmd, got, want)
		}
	}
	// The command bytes are the specification's (section 8.1 / section 6).
	for cmd, want := range map[byte]byte{
		CmdMakeCredential: 0x01, CmdGetAssertion: 0x02, CmdGetInfo: 0x04, CmdClientPIN: 0x06,
		CmdReset: 0x07, CmdGetNextAssertion: 0x08, CmdBioEnrollment: 0x09, CmdCredentialMgmt: 0x0A,
		CmdSelection: 0x0B, CmdLargeBlobs: 0x0C, CmdConfig: 0x0D, CmdBioEnrollmentPre: 0x40, CmdCredentialMgmtPre: 0x41,
	} {
		if cmd != want {
			t.Errorf("constant %#x, want %#x", cmd, want)
		}
	}
}

func TestPolicyErrorFormat(t *testing.T) {
	err := &PolicyError{Cmd: CmdReset, Reason: "why"}
	if got := err.Error(); got != "fidobroker: authenticatorReset refused: why" {
		t.Errorf("%q", got)
	}
	if !errors.Is(err, ErrPolicy) || errors.Is(err, ErrCBOR) {
		t.Error("errors.Is")
	}
}

func TestTruncatedRPInReason(t *testing.T) {
	p := testPolicy(t)
	id := strings.Repeat("b", 100)
	err := p.Check(CmdGetAssertion, gaReq().with(1, ct(id)).enc(), false)
	if err == nil || strings.Contains(err.Error(), id) || !strings.Contains(err.Error(), strings.Repeat("b", 64)+"...") {
		t.Errorf("%v", err)
	}
	short := strings.Repeat("b", 64)
	err = p.Check(CmdGetAssertion, gaReq().with(1, ct(short)).enc(), false)
	if err == nil || !strings.Contains(err.Error(), short) || strings.Contains(err.Error(), "...") {
		t.Errorf("a 64-byte ID was truncated: %v", err)
	}
}

func FuzzPolicyCheck(f *testing.F) {
	p, _ := NewPolicy(rp)
	for _, s := range []struct {
		cmd byte
		b   []byte
	}{
		{CmdMakeCredential, mcReq().enc()}, {CmdGetAssertion, gaReq().enc()},
		{CmdClientPIN, pinTokenReq().enc()}, {CmdClientPIN, pinKeyAgree().enc()},
		{CmdGetInfo, nil}, {CmdReset, nil}, {CmdGetNextAssertion, nil},
	} {
		f.Add(s.cmd, s.b, false)
	}
	f.Fuzz(func(t *testing.T, cmd byte, params []byte, after bool) {
		err := p.Check(cmd, params, after)
		if err == nil {
			// Whatever is allowed is one of the commands the brief names, and
			// anything with parameters is valid canonical CBOR.
			switch cmd {
			case CmdMakeCredential, CmdGetAssertion, CmdClientPIN:
				if Validate(params) != nil {
					t.Fatalf("allowed invalid CBOR: %x", params)
				}
			case CmdGetInfo, CmdSelection, CmdGetNextAssertion:
				if len(params) != 0 {
					t.Fatalf("allowed parameters on %s", CommandName(cmd))
				}
			default:
				t.Fatalf("allowed %s", CommandName(cmd))
			}
		} else if !errors.Is(err, ErrPolicy) {
			t.Fatalf("not a policy error: %v", err)
		}
	})
}
