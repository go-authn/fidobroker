// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import "fmt"

// The service runs the installed executable as a privileged account, so whoever
// can replace that file, or the directory holding it, or any directory above it,
// can run code as that account. Install therefore refuses an executable that an
// account other than the trusted ones can change. The decision is pure and lives
// here; installpath_windows.go reads the access-control lists it judges.

// Access rights (winnt.h) that let an account change an object.
const (
	rightAddFile     = 0x00000002 // FILE_WRITE_DATA, FILE_ADD_FILE
	rightAppendData  = 0x00000004 // FILE_APPEND_DATA
	rightDeleteChild = 0x00000040 // FILE_DELETE_CHILD
	rightDelete      = 0x00010000 // DELETE
	rightWriteDAC    = 0x00040000 // WRITE_DAC
	rightWriteOwner  = 0x00080000 // WRITE_OWNER
	rightGenericAll  = 0x10000000 // GENERIC_ALL
	rightGenericWr   = 0x40000000 // GENERIC_WRITE

	rightsAdmin = rightWriteDAC | rightWriteOwner | rightGenericAll | rightGenericWr

	// What matters on each object of the chain:
	//   the file: rewriting, extending or deleting it;
	//   its directory: those, and adding a file next to it (a library the
	//   executable would load) or deleting a child;
	//   every directory above: deleting a child (renaming the directory away)
	//   or deleting itself.
	maskFile     = rightAddFile | rightAppendData | rightDelete | rightsAdmin
	maskParent   = maskFile | rightDeleteChild
	maskAncestor = rightDeleteChild | rightDelete | rightsAdmin
)

// trustedSIDs may change the executable: SYSTEM, the built-in Administrators
// and TrustedInstaller.
var trustedSIDs = map[string]bool{
	"S-1-5-18":     true,
	"S-1-5-32-544": true,
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true,
}

// ace is the part of an access-control entry the decision reads.
type ace struct {
	sid         string
	mask        uint32
	inheritOnly bool // applies to children only, not to the object itself
}

// objACL is what the system says about one object: its owner and its allow
// entries (deny entries are left out: ignoring them can only refuse more).
type objACL struct {
	path     string
	owner    string
	nullDACL bool // no DACL at all: everybody has every right
	aces     []ace
	mask     uint32 // the rights that matter here: maskFile, maskParent or maskAncestor
}

// untrustedWriter returns an error naming the first account outside
// trustedSIDs that can change o.
func untrustedWriter(o objACL) error {
	if o.nullDACL {
		return fmt.Errorf("%s has no access-control list: everybody can change it", o.path)
	}
	if !trustedSIDs[o.owner] {
		return fmt.Errorf("%s is owned by %s, which is not SYSTEM, Administrators or TrustedInstaller", o.path, o.owner)
	}
	for _, a := range o.aces {
		if a.inheritOnly || a.mask&o.mask == 0 || trustedSIDs[a.sid] {
			continue
		}
		return fmt.Errorf("%s can be changed by %s", o.path, a.sid)
	}
	return nil
}

// checkChain judges every object of an executable's chain and returns the first
// refusal.
func checkChain(chain []objACL) error {
	for _, o := range chain {
		if err := untrustedWriter(o); err != nil {
			return err
		}
	}
	return nil
}
