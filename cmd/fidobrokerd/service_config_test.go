// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"reflect"
	"testing"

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

	cfg, err = serviceConfig(`C:\fidobrokerd.exe`, "p", "", []string{"example.org"}, "LocalSystem")
	if err != nil || cfg.Account != svc.AccountLocalSystem {
		t.Errorf("localsystem: %+v, %v", cfg, err)
	}
	if !reflect.DeepEqual(cfg.Args, []string{"--listen", "p", "--rp", "example.org"}) {
		t.Errorf("Args without --allow = %q", cfg.Args)
	}
}

func TestServiceConfigRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		addr, account string
		rps           []string
	}{
		"no listen":       {"", "virtual", []string{"example.org"}},
		"no rp":           {"p", "virtual", nil},
		"unknown account": {"p", "networkservice", []string{"example.org"}},
	} {
		if _, err := serviceConfig(`C:\x.exe`, c.addr, "", c.rps, c.account); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
