// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"strings"
	"testing"
)

const (
	sidSystem = "S-1-5-18"
	sidAdmins = "S-1-5-32-544"
	sidUsers  = "S-1-5-32-545"
	sidAuth   = "S-1-5-11"
)

func trusted(path string, mask uint32) objACL {
	return objACL{path: path, owner: sidAdmins, mask: mask, aces: []ace{
		{sid: sidAdmins, mask: 0x1f01ff},
		{sid: sidSystem, mask: 0x1f01ff},
		{sid: sidUsers, mask: 0x1200a9}, // read and execute
	}}
}

func TestChainOfTrustedObjectsIsAccepted(t *testing.T) {
	chain := []objACL{
		trusted(`C:\Program Files\fidobroker\fidobrokerd.exe`, maskFile),
		trusted(`C:\Program Files\fidobroker`, maskParent),
		trusted(`C:\Program Files`, maskAncestor),
		trusted(`C:\`, maskAncestor),
	}
	if err := checkChain(chain); err != nil {
		t.Fatal(err)
	}
}

func TestChainRefusals(t *testing.T) {
	with := func(o objACL, a ace) objACL { o.aces = append(append([]ace(nil), o.aces...), a); return o }
	for _, tc := range []struct {
		name string
		o    objACL
		want string
	}{
		{"no DACL", objACL{path: "f", owner: sidAdmins, nullDACL: true, mask: maskFile}, "no access-control list"},
		{"untrusted owner", func() objACL { o := trusted("f", maskFile); o.owner = sidUsers; return o }(), "owned by " + sidUsers},
		{"file: write data", with(trusted("f", maskFile), ace{sid: sidAuth, mask: rightAddFile}), sidAuth},
		{"file: append", with(trusted("f", maskFile), ace{sid: sidAuth, mask: rightAppendData}), sidAuth},
		{"file: delete", with(trusted("f", maskFile), ace{sid: sidAuth, mask: rightDelete}), sidAuth},
		{"file: write DAC", with(trusted("f", maskFile), ace{sid: sidAuth, mask: rightWriteDAC}), sidAuth},
		{"file: write owner", with(trusted("f", maskFile), ace{sid: sidAuth, mask: rightWriteOwner}), sidAuth},
		{"file: generic write", with(trusted("f", maskFile), ace{sid: sidAuth, mask: rightGenericWr}), sidAuth},
		{"file: generic all", with(trusted("f", maskFile), ace{sid: sidAuth, mask: rightGenericAll}), sidAuth},
		{"parent: add a file", with(trusted("d", maskParent), ace{sid: sidAuth, mask: rightAddFile}), sidAuth},
		{"parent: delete a child", with(trusted("d", maskParent), ace{sid: sidAuth, mask: rightDeleteChild}), sidAuth},
		{"ancestor: delete a child", with(trusted("a", maskAncestor), ace{sid: sidAuth, mask: rightDeleteChild}), sidAuth},
		{"ancestor: delete itself", with(trusted("a", maskAncestor), ace{sid: sidAuth, mask: rightDelete}), sidAuth},
		{"ancestor: write DAC", with(trusted("a", maskAncestor), ace{sid: sidAuth, mask: rightWriteDAC}), sidAuth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkChain([]objACL{tc.o})
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), tc.o.path) {
				t.Fatalf("err = %v, want one naming %q and %q", err, tc.want, tc.o.path)
			}
		})
	}
}

// What a right does not reach is not a refusal: adding a file or a folder
// above the executable's directory cannot replace it, and an entry that only
// applies to children does not apply to the object itself.
func TestChainAcceptsWhatCannotReplaceTheFile(t *testing.T) {
	with := func(o objACL, a ace) objACL { o.aces = append(append([]ace(nil), o.aces...), a); return o }
	for name, o := range map[string]objACL{
		"ancestor: add a file or folder": with(trusted("a", maskAncestor), ace{sid: sidAuth, mask: rightAddFile | rightAppendData}),
		"inherit-only entry":             with(trusted("f", maskFile), ace{sid: sidAuth, mask: rightGenericAll, inheritOnly: true}),
		"file: read only":                with(trusted("f", maskFile), ace{sid: sidAuth, mask: 0x1200a9}),
		"another trusted account":        with(trusted("f", maskFile), ace{sid: "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", mask: rightGenericAll}),
	} {
		if err := checkChain([]objACL{o}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The first refusal along the chain is the one reported, and a later object
// cannot make up for it.
func TestChainRefusesWhenOnlyAnAncestorIsOpen(t *testing.T) {
	open := trusted(`C:\tools`, maskAncestor)
	open.aces = append(open.aces, ace{sid: sidAuth, mask: rightDeleteChild})
	chain := []objACL{
		trusted(`C:\tools\x\fidobrokerd.exe`, maskFile),
		trusted(`C:\tools\x`, maskParent),
		open,
		trusted(`C:\`, maskAncestor),
	}
	err := checkChain(chain)
	if err == nil || !strings.Contains(err.Error(), `C:\tools `) {
		t.Fatalf("err = %v", err)
	}
}
