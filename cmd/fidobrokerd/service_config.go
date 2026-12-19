// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"
	"strings"

	"github.com/go-mswin/svc"
)

// serviceName is the Windows service name; the virtual account is
// NT SERVICE\fidobroker.
const serviceName = "fidobroker"

// serviceSDDL is the DACL of the service object: Administrators and SYSTEM
// only. Nobody else can start, stop, query or reconfigure the service. It is
// svc.DefaultSDDL, spelled out so a test pins it: widening it (for example
// with (A;;RP;;;AU), which lets any authenticated user start the service) is a
// decision for the security review, not a default.
const serviceSDDL = "D:P(A;;GA;;;BA)(A;;GA;;;SY)"

// serviceConfig builds the service definition for exe, started with the given
// flags. account is "virtual" (NT SERVICE\fidobroker, the default) or
// "localsystem", the documented fallback when the virtual account cannot open
// the FIDO HID device.
func serviceConfig(exe, addr, allow string, rps []string, account string) (svc.Config, error) {
	var acct svc.Account
	switch strings.ToLower(account) {
	case "", "virtual":
		acct = svc.AccountVirtual
	case "localsystem":
		acct = svc.AccountLocalSystem
	default:
		return svc.Config{}, fmt.Errorf("--account must be virtual or localsystem, not %q", account)
	}
	if addr == "" {
		return svc.Config{}, fmt.Errorf("--listen is required")
	}
	if len(rps) == 0 {
		return svc.Config{}, fmt.Errorf("at least one --rp is required")
	}
	args := []string{"--listen", addr}
	if allow != "" {
		args = append(args, "--allow", allow)
	}
	for _, rp := range rps {
		args = append(args, "--rp", rp)
	}
	return svc.Config{
		Name:        serviceName,
		DisplayName: "FIDO broker",
		Description: "Forwards the CTAP2 requests its policy allows from one account to a FIDO authenticator.",
		Exe:         exe,
		Args:        args,
		Account:     acct,
		StartType:   svc.StartAutomatic,
		SDDL:        serviceSDDL,
	}, nil
}
