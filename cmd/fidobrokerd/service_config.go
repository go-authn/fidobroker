// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-authn/fidobroker"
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
	// The service does not run as the account that should reach it, so the
	// daemon's own default for --allow (the account running it) would be the
	// virtual account itself: nobody could connect. Refuse now, not at the
	// first start.
	if allow == "" {
		return svc.Config{}, fmt.Errorf("--allow is required: the service runs as its own account, so it cannot default to the one that should connect")
	}
	if len(rps) == 0 {
		return svc.Config{}, fmt.Errorf("at least one --rp is required")
	}
	// The same check the daemon makes at start, so a service that could never
	// start is not installed.
	if _, err := fidobroker.NewPolicy(rps...); err != nil {
		return svc.Config{}, err
	}
	args := []string{"--listen", addr, "--allow", allow}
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
		// CrashOnly: restart the process only when it dies, never when the
		// handler returns an error. What makes this daemon return an error (a
		// pipe name in use, an address it refuses, a bad flag, a listener that
		// failed) comes back identically after a restart, so restarting it
		// repeats the failure and fills the event log; a crash is what a restart
		// can cure. It also does not depend on the failure-actions flag, which
		// Windows applies only from the next system start.
		Recovery: svc.Recovery{CrashOnly: true},
		SDDL:     serviceSDDL,
	}, nil
}

// stopFailure words an error of svc.Stop or svc.Uninstall. A timeout means the
// service is still STOP_PENDING: Uninstall has then NOT deleted it, and the
// operator must know it is neither stopped nor removed.
func stopFailure(verb string, timeout time.Duration, err error) error {
	if errors.Is(err, svc.ErrTimeout) {
		if verb == "uninstall" {
			return fmt.Errorf("the service did not stop within %v, so it was NOT uninstalled: it is still stopping; wait for it or end its process, then run uninstall again: %w", timeout, err)
		}
		return fmt.Errorf("the service did not stop within %v: it is still stopping; wait for it or end its process: %w", timeout, err)
	}
	return err
}
