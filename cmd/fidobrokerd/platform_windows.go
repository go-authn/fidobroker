// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"

	"github.com/go-authn/fido"
	mswin "github.com/go-mswin/fido"
)

func platformOpen(ctx context.Context) (*fido.Key, error) { return mswin.Open(ctx) }

// platformWarning: raw FIDO HID access needs elevation on Windows 10 1903+.
//
// TODO(service): a thin Windows service wrapper (go-mswin/svc, unreleased).
// Until then run the daemon from an elevated task or a service manager of your
// choice; see the README for the untested account question.
func platformWarning() string {
	if !mswin.Elevated() {
		return "this process is not elevated; Windows 10 1903+ refuses raw FIDO HID access without elevation"
	}
	return ""
}
