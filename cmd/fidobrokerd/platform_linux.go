// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"

	"github.com/go-authn/fido"
	linux "github.com/go-gnulinux/fido"
)

func platformOpen(ctx context.Context) (*fido.Key, error) { return linux.Open(ctx) }

func platformWarning() string { return "" }
