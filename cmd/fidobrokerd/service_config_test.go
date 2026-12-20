// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-mswin/svc"
)

// The service object is reachable by Administrators and SYSTEM only: no start
// right for any other account, no deny entry, nothing else.
func TestServiceSDDLIsAdministratorsAndSystemOnly(t *testing.T) {
	if serviceSDDL != "D:P(A;;GA;;;BA)(A;;GA;;;SY)" {
		t.Errorf("serviceSDDL = %q", serviceSDDL)
	}
	if err := svc.ValidateSDDL(serviceSDDL); err != nil {
		t.Errorf("svc refuses the SDDL: %v", err)
	}
	cfg, err := serviceConfig(`C:\fidobrokerd.exe`, `\\.\pipe\fidobroker`, "S-1-5-21-1-2-3-1001", []string{"example.org"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SDDL != serviceSDDL {
		t.Errorf("cfg.SDDL = %q", cfg.SDDL)
	}
}

func TestServiceConfig(t *testing.T) {
	cfg, err := serviceConfig(`C:\fidobrokerd.exe`, `\\.\pipe\fidobroker`, "S-1-5-21-1-2-3-1001", []string{"example.org", "example.com"}, "virtual")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--listen", `\\.\pipe\fidobroker`, "--allow", "S-1-5-21-1-2-3-1001", "--rp", "example.org", "--rp", "example.com"}
	if !reflect.DeepEqual(cfg.Args, want) {
		t.Errorf("Args = %q", cfg.Args)
	}
	if cfg.Account != svc.AccountVirtual || cfg.Name != "fidobroker" || cfg.StartType != svc.StartAutomatic {
		t.Errorf("cfg = %+v", cfg)
	}
	if err := svc.ValidateName(cfg.Name); err != nil {
		t.Error(err)
	}
	if err := svc.ValidateExe(cfg.Exe); err != nil {
		t.Logf("ValidateExe on this OS: %v", err) // the path is a Windows one
	}
	if err := svc.ValidateArgs(cfg.Args); err != nil {
		t.Error(err)
	}

	cfg, err = serviceConfig(`C:\fidobrokerd.exe`, "p", "S-1-5-21-1-2-3-1001", []string{"example.org"}, "LocalSystem")
	if err != nil || cfg.Account != svc.AccountLocalSystem {
		t.Errorf("localsystem: %+v, %v", cfg, err)
	}
}

func TestServiceConfigRefuses(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	for name, c := range map[string]struct {
		addr, allow, account string
		rps                  []string
		want                 string
	}{
		"no listen":       {"", sid, "virtual", []string{"example.org"}, "--listen"},
		"no allow":        {"p", "", "virtual", []string{"example.org"}, "--allow is required"},
		"no rp":           {"p", sid, "virtual", nil, "--rp"},
		"empty rp":        {"p", sid, "virtual", []string{""}, "empty RP ID"},
		"wildcard rp":     {"p", sid, "virtual", []string{"example.org", "*.example.org"}, "wildcards"},
		"unknown account": {"p", sid, "networkservice", []string{"example.org"}, "--account"},
	} {
		_, err := serviceConfig(`C:\x.exe`, c.addr, c.allow, c.rps, c.account)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one containing %q", name, err, c.want)
		}
	}
}

// A handler that returns an error is never restarted (CrashOnly): the failure
// would come back identically.
func TestServiceConfigRestartsOnCrashesOnly(t *testing.T) {
	cfg, err := serviceConfig(`C:\x.exe`, "p", "S-1-5-21-1-2-3-1001", []string{"example.org"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Recovery.CrashOnly || cfg.Recovery.Disabled {
		t.Errorf("Recovery = %+v", cfg.Recovery)
	}
}

func TestStopFailure(t *testing.T) {
	timeout := 30 * time.Second
	err := stopFailure("uninstall", timeout, svc.ErrTimeout)
	if !errors.Is(err, svc.ErrTimeout) || !strings.Contains(err.Error(), "NOT uninstalled") || !strings.Contains(err.Error(), "30s") {
		t.Errorf("uninstall timeout: %v", err)
	}
	err = stopFailure("stop", timeout, svc.ErrTimeout)
	if !errors.Is(err, svc.ErrTimeout) || strings.Contains(err.Error(), "NOT uninstalled") || !strings.Contains(err.Error(), "still stopping") {
		t.Errorf("stop timeout: %v", err)
	}
	other := errors.New("access denied")
	if got := stopFailure("stop", timeout, other); got != other {
		t.Errorf("another error was changed: %v", got)
	}
	if got := stopFailure("stop", timeout, nil); got != nil {
		t.Errorf("nil became %v", got)
	}
}
