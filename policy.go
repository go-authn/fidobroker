// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// CTAP2 command bytes (CTAP 2.1 section 6, one per authenticatorXxx command).
const (
	CmdMakeCredential    byte = 0x01
	CmdGetAssertion      byte = 0x02
	CmdGetInfo           byte = 0x04
	CmdClientPIN         byte = 0x06
	CmdReset             byte = 0x07
	CmdGetNextAssertion  byte = 0x08
	CmdBioEnrollment     byte = 0x09
	CmdCredentialMgmt    byte = 0x0A
	CmdSelection         byte = 0x0B
	CmdLargeBlobs        byte = 0x0C
	CmdConfig            byte = 0x0D
	CmdBioEnrollmentPre  byte = 0x40 // prototype, CTAP 2.1 section 6.12
	CmdCredentialMgmtPre byte = 0x41 // prototype, CTAP 2.1 section 6.13
)

// ClientPIN subCommands (CTAP 2.1 section 6.5.5) and the permission bits of
// section 6.5.5.7 the policy lets through.
const (
	subGetKeyAgreement   = 0x02
	subGetPinUvAuthTokUV = 0x06 // getPinUvAuthTokenUsingUvWithPermissions
	permMakeCredential   = 0x01
	permGetAssertion     = 0x02
)

// ErrPolicy is what every refusal matches with errors.Is.
var ErrPolicy = errors.New("fidobroker: refused by policy")

// PolicyError is a request the policy refused.
type PolicyError struct {
	Cmd    byte
	Reason string
	// format is the constant format string of the refusal: one value per
	// reason, so the set of values is closed at compile time. The server keys
	// its log limiter on it, never on Reason, which holds client text.
	format string
	// kind tells apart refusals that share a format because it prints a value:
	// a name from a fixed table (see errKind, small, subName), never client
	// text, so the limiter's key space stays closed.
	kind string
}

func (e *PolicyError) Error() string {
	return fmt.Sprintf("fidobroker: %s refused: %s", CommandName(e.Cmd), e.Reason)
}

// Is makes errors.Is(err, ErrPolicy) hold.
func (e *PolicyError) Is(target error) bool { return target == ErrPolicy }

// refuse builds a refusal. Every caller passes a constant format string (a
// string literal or a constant expression), never text taken from a request:
// the format is kept as the reason's identity for the log limiter, so it must
// come from a set that is closed at compile time.
//
// When an argument is an error (the "%v" refusals), the refusal's kind is that
// error's kind from a fixed table; see errKind.
func refuse(cmd byte, format string, a ...any) error {
	kind := ""
	for _, x := range a {
		if err, ok := x.(error); ok {
			kind = errKind(err)
		}
	}
	return &PolicyError{Cmd: cmd, Reason: fmt.Sprintf(format, a...), format: format, kind: kind}
}

// refuseKind is refuse for a format that prints a request value: kind must be
// a name from a closed table (subName, small), never text of the request.
func refuseKind(cmd byte, kind, format string, a ...any) error {
	return &PolicyError{Cmd: cmd, Reason: fmt.Sprintf(format, a...), format: format, kind: kind}
}

// errProtocol is the refusal of a pinUvAuthProtocol other than 1 and 2.
var errProtocol = errors.New("pinUvAuthProtocol must be 1 or 2")

// errKind names an error from a closed set: the decoder's reasons (every
// cborError is made by bad with a constant string), the protocol error, or
// "other". It never returns text taken from a request.
func errKind(err error) string {
	var ce *cborError
	switch {
	case errors.As(err, &ce):
		return "cbor: " + ce.why
	case errors.Is(err, errProtocol):
		return "protocol"
	}
	return "other"
}

// small names a value of a small closed domain (a map key, a permission
// bitmask): the value itself below limit, one bucket above.
func small(v, limit uint64) string {
	if v >= limit {
		return "other"
	}
	return fmt.Sprintf("%#02x", v)
}

// subName names a ClientPIN subCommand of CTAP 2.1 section 6.5.5, and "other"
// for any value the specification does not give.
func subName(sub uint64) string {
	switch sub {
	case 0x01:
		return "getPinRetries"
	case 0x02:
		return "getKeyAgreement"
	case 0x03:
		return "setPIN"
	case 0x04:
		return "changePIN"
	case 0x05:
		return "getPinToken"
	case 0x06:
		return "getPinUvAuthTokenUsingUvWithPermissions"
	case 0x07:
		return "getUVRetries"
	case 0x08:
		return "getPinUvAuthTokenUsingPinWithPermissions"
	}
	return "other"
}

// CommandName is the specification's name for a command byte, for messages.
func CommandName(cmd byte) string {
	switch cmd {
	case CmdMakeCredential:
		return "authenticatorMakeCredential"
	case CmdGetAssertion:
		return "authenticatorGetAssertion"
	case CmdGetInfo:
		return "authenticatorGetInfo"
	case CmdClientPIN:
		return "authenticatorClientPIN"
	case CmdReset:
		return "authenticatorReset"
	case CmdGetNextAssertion:
		return "authenticatorGetNextAssertion"
	case CmdBioEnrollment:
		return "authenticatorBioEnrollment"
	case CmdCredentialMgmt:
		return "authenticatorCredentialManagement"
	case CmdSelection:
		return "authenticatorSelection"
	case CmdLargeBlobs:
		return "authenticatorLargeBlobs"
	case CmdConfig:
		return "authenticatorConfig"
	case CmdBioEnrollmentPre:
		return "prototype authenticatorBioEnrollment"
	case CmdCredentialMgmtPre:
		return "prototype authenticatorCredentialManagement"
	}
	return fmt.Sprintf("command %#02x", cmd)
}

// Policy decides which CTAP2 requests may reach the key. It is OS-independent
// and default-deny: a command it does not name is refused.
//
// A Policy is immutable after [NewPolicy] and safe for concurrent use.
type Policy struct {
	rps map[string]struct{}
}

// maxRPID is the longest relying party identifier accepted in an allow-list or
// a request. WebAuthn does not bound it, and the broker needs a bound.
const maxRPID = 255

// NewPolicy returns a policy that lets MakeCredential, GetAssertion and the
// ClientPIN token request through for exactly these relying party identifiers
// (exact string match: no wildcard, no suffix, no case folding). With none, only
// GetInfo and Selection are allowed.
func NewPolicy(rpIDs ...string) (*Policy, error) {
	p := &Policy{rps: make(map[string]struct{}, len(rpIDs))}
	for _, id := range rpIDs {
		switch {
		case id == "":
			return nil, errors.New("fidobroker: an empty RP ID cannot be allow-listed")
		case len(id) > maxRPID || !utf8.ValidString(id):
			return nil, fmt.Errorf("fidobroker: RP ID %q is too long or not UTF-8", id)
		case strings.ContainsAny(id, "*?"):
			return nil, fmt.Errorf("fidobroker: RP ID %q: wildcards are not supported, list each ID", id)
		}
		p.rps[id] = struct{}{}
	}
	return p, nil
}

// allowed reports whether id is allow-listed.
func (p *Policy) allowed(id string) bool {
	_, ok := p.rps[id]
	return ok
}

// Check decides one request. cmd is the command byte and params the CBOR that
// follows it. afterAssertion is true when the previous request on this
// connection was a GetAssertion or GetNextAssertion the key answered with
// success: it is the only state in which GetNextAssertion is allowed
// (CTAP 2.1 section 6.3 continues an assertion that section 6.2 started).
//
// Check returns nil to allow, or a *[PolicyError]. It reads params but never
// changes them: what the key receives is the caller's original bytes.
func (p *Policy) Check(cmd byte, params []byte, afterAssertion bool) error {
	if len(params)+1 > MaxRequest {
		return refuse(cmd, "request is %d bytes, the limit is %d", len(params)+1, MaxRequest)
	}
	switch cmd {
	case CmdGetInfo, CmdSelection:
		if len(params) != 0 {
			return refuse(cmd, "takes no parameters")
		}
		return nil
	case CmdGetNextAssertion:
		if len(params) != 0 {
			return refuse(cmd, "takes no parameters")
		}
		if !afterAssertion {
			return refuse(cmd, "no allowed GetAssertion is in progress on this connection")
		}
		return nil
	case CmdMakeCredential:
		return p.checkMakeCredential(params)
	case CmdGetAssertion:
		return p.checkGetAssertion(params)
	case CmdClientPIN:
		return p.checkClientPIN(params)
	}
	return refuse(cmd, "not an allowed command")
}

// MakeCredential request keys, CTAP 2.1 section 6.1: 0x01 clientDataHash,
// 0x02 rp, 0x03 user, 0x04 pubKeyCredParams, 0x05 excludeList, 0x06 extensions,
// 0x07 options, 0x08 pinUvAuthParam, 0x09 pinUvAuthProtocol,
// 0x0A enterpriseAttestation.
const (
	mcRP                = 0x02
	mcOptions           = 0x07
	mcPinUvAuthParam    = 0x08
	mcPinUvAuthProtocol = 0x09
	mcMaxKey            = 0x09 // 0x0A, enterpriseAttestation, is refused
)

func (p *Policy) checkMakeCredential(params []byte) error {
	const cmd = CmdMakeCredential
	m, err := uintMap(params)
	if err != nil {
		return refuse(cmd, "%v", err)
	}
	if err := onlyKeys(cmd, m, 0x01, mcMaxKey); err != nil {
		return err
	}
	rpRaw, ok := m[mcRP]
	if !ok {
		return refuse(cmd, "no rp")
	}
	rp, err := textMap(rpRaw)
	if err != nil {
		return refuse(cmd, "rp: %v", err)
	}
	if err := p.checkRP(cmd, "rp.id", rp["id"]); err != nil {
		return err
	}
	if err := checkOptions(cmd, m[mcOptions]); err != nil {
		return err
	}
	return checkUV(cmd, m, mcPinUvAuthParam, mcPinUvAuthProtocol)
}

// GetAssertion request keys, CTAP 2.1 section 6.2: 0x01 rpId,
// 0x02 clientDataHash, 0x03 allowList, 0x04 extensions, 0x05 options,
// 0x06 pinUvAuthParam, 0x07 pinUvAuthProtocol.
const (
	gaRPID              = 0x01
	gaOptions           = 0x05
	gaPinUvAuthParam    = 0x06
	gaPinUvAuthProtocol = 0x07
)

func (p *Policy) checkGetAssertion(params []byte) error {
	const cmd = CmdGetAssertion
	m, err := uintMap(params)
	if err != nil {
		return refuse(cmd, "%v", err)
	}
	if err := onlyKeys(cmd, m, 0x01, gaPinUvAuthProtocol); err != nil {
		return err
	}
	if err := p.checkRP(cmd, "rpId", m[gaRPID]); err != nil {
		return err
	}
	if err := checkOptions(cmd, m[gaOptions]); err != nil {
		return err
	}
	return checkUV(cmd, m, gaPinUvAuthParam, gaPinUvAuthProtocol)
}

// ClientPIN request keys, CTAP 2.1 section 6.5.5: 0x01 pinUvAuthProtocol,
// 0x02 subCommand, 0x03 keyAgreement, 0x04 pinUvAuthParam, 0x05 newPinEnc,
// 0x06 pinHashEnc, 0x09 permissions, 0x0A rpId.
const (
	cpProtocol    = 0x01
	cpSubCommand  = 0x02
	cpKeyAgree    = 0x03
	cpPermissions = 0x09
	cpRPID        = 0x0A
)

func (p *Policy) checkClientPIN(params []byte) error {
	const cmd = CmdClientPIN
	m, err := uintMap(params)
	if err != nil {
		return refuse(cmd, "%v", err)
	}
	sub, ok := asUint(m[cpSubCommand])
	if !ok {
		return refuse(cmd, "no subCommand")
	}
	switch sub {
	case subGetKeyAgreement:
		// getKeyAgreement: the platform's half of the shared secret. Only the
		// protocol number accompanies it.
		for k := range m {
			if k != cpProtocol && k != cpSubCommand {
				return refuseKind(cmd, small(k, 0x10), "getKeyAgreement carries key %#02x", k)
			}
		}
		if _, err := protocolOf(m[cpProtocol]); err != nil {
			return refuse(cmd, "%v", err)
		}
		return nil
	case subGetPinUvAuthTokUV:
		// getPinUvAuthTokenUsingUvWithPermissions: built-in user verification
		// (no PIN crosses the broker), for the make-credential and
		// get-assertion permissions only, bound to an allow-listed RP.
		for k := range m {
			switch k {
			case cpProtocol, cpSubCommand, cpKeyAgree, cpPermissions, cpRPID:
			default:
				return refuseKind(cmd, small(k, 0x10), "getPinUvAuthTokenUsingUvWithPermissions carries key %#02x", k)
			}
		}
		if _, err := protocolOf(m[cpProtocol]); err != nil {
			return refuse(cmd, "%v", err)
		}
		if _, ok := m[cpKeyAgree]; !ok {
			return refuse(cmd, "no keyAgreement")
		}
		perms, ok := asUint(m[cpPermissions])
		if !ok {
			return refuse(cmd, "no permissions")
		}
		if perms == 0 || perms&^(permMakeCredential|permGetAssertion) != 0 {
			return refuseKind(cmd, small(perms, 0x40), "permissions %#x: only mc (0x01) and ga (0x02) are allowed", perms)
		}
		return p.checkRP(cmd, "rpId", m[cpRPID])
	}
	return refuseKind(cmd, subName(sub), "subCommand %#02x is not allowed (only getKeyAgreement 0x02 and "+
		"getPinUvAuthTokenUsingUvWithPermissions 0x06)", sub)
}

// checkRP requires raw to be a text string on the allow-list.
func (p *Policy) checkRP(cmd byte, what string, raw []byte) error {
	if raw == nil {
		return refuse(cmd, "no %s", what)
	}
	id, ok := asText(raw)
	if !ok {
		return refuse(cmd, "%s is not a text string", what)
	}
	// The allow-list holds no ID longer than maxRPID, so a longer one is not on it.
	if !p.allowed(id) {
		return refuse(cmd, "%s %q is not allow-listed", what, truncate(id))
	}
	return nil
}

func truncate(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// onlyKeys refuses a request carrying a key outside [lo, hi]: a key this
// policy has not read is a key it cannot vouch for.
func onlyKeys(cmd byte, m map[uint64][]byte, lo, hi uint64) error {
	for k := range m {
		if k < lo || k > hi {
			return refuseKind(cmd, small(k, 0x10), "parameter key %#02x is not allowed", k)
		}
	}
	return nil
}

// checkOptions refuses the option that would drop user presence: a broker that
// lets a program ask for "up": false could have the key answer with no touch.
func checkOptions(cmd byte, raw []byte) error {
	if raw == nil {
		return nil
	}
	opts, err := textMap(raw)
	if err != nil {
		return refuse(cmd, "options: %v", err)
	}
	if v, ok := opts["up"]; ok {
		up, isBool := asBool(v)
		if !isBool || !up {
			return refuse(cmd, "option up must be absent or true")
		}
	}
	return nil
}

func protocolOf(raw []byte) (uint64, error) {
	v, ok := asUint(raw)
	if !ok || (v != 1 && v != 2) {
		return 0, errProtocol
	}
	return v, nil
}

// checkUV requires the evidence of user verification: a pinUvAuthParam and the
// protocol it was made with. The broker cannot check the HMAC -- it holds no
// token -- so this is the shape of "UV required", not its proof; the
// authenticator verifies the proof (CTAP 2.1 section 6.1.2, step 11.1.1, for
// MakeCredential).
func checkUV(cmd byte, m map[uint64][]byte, paramKey, protoKey uint64) error {
	raw, ok := m[paramKey]
	if !ok {
		return refuse(cmd, "no pinUvAuthParam: user verification is required")
	}
	param, ok := asBytes(raw)
	if !ok || len(param) < 16 || len(param) > 32 {
		return refuse(cmd, "pinUvAuthParam must be 16 to 32 bytes")
	}
	if _, err := protocolOf(m[protoKey]); err != nil {
		return refuse(cmd, "%v", err)
	}
	return nil
}
