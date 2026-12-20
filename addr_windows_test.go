// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package fidobroker

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
)

// testAddr is a fresh named-pipe name.
func testAddr(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	rand.Read(b)
	return `\\.\pipe\fidobroker-test-` + hex.EncodeToString(b)
}
