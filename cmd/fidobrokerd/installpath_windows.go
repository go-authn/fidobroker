// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// checkExecutable refuses an executable that an account other than SYSTEM,
// Administrators and TrustedInstaller can replace: the file, its directory and
// every directory above it are read and judged by checkChain. It follows
// symbolic links first, so the chain is the one of the file that would run.
//
// This reads the access-control lists and nothing else. It has not run on a
// real Windows host (see the README); anything it cannot read or understand is a
// refusal, not a pass.
func checkExecutable(exe string) error {
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return err
	}
	if real, err = filepath.Abs(real); err != nil {
		return err
	}
	var chain []objACL
	for p, i := real, 0; ; i++ {
		mask := uint32(maskAncestor)
		switch i {
		case 0:
			mask = maskFile
		case 1:
			mask = maskParent
		}
		o, err := readACL(p, mask)
		if err != nil {
			return fmt.Errorf("cannot verify who can change %s: %w", p, err)
		}
		chain = append(chain, o)
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	return checkChain(chain)
}

func readACL(path string, mask uint32) (objACL, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return objACL{}, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return objACL{}, err
	}
	if owner == nil {
		return objACL{}, errors.New("no owner")
	}
	o := objACL{path: path, owner: owner.String(), mask: mask}
	acl, _, err := sd.DACL()
	if err != nil {
		return objACL{}, err
	}
	if acl == nil {
		o.nullDACL = true
		return o, nil
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &a); err != nil {
			return objACL{}, err
		}
		switch a.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue // ignoring a deny can only refuse more
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return objACL{}, fmt.Errorf("an access-control entry of type %d is not understood", a.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&a.SidStart))
		o.aces = append(o.aces, ace{
			sid:         sid.String(),
			mask:        uint32(a.Mask),
			inheritOnly: a.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0,
		})
	}
	return o, nil
}
