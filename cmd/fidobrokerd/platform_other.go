// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows && !darwin && !linux

package main

import (
	"context"
	"errors"

	"github.com/go-authn/fido"
)

func platformOpen(context.Context) (*fido.Key, error) {
	return nil, errors.New("no FIDO transport for this operating system")
}

func platformWarning() string { return "" }
