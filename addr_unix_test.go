// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package fidobroker

import (
	"os"
	"path/filepath"
	"testing"
)

// testAddr is a socket address in a directory that does not exist yet (the
// listener makes it, 0700). The base is short: a unix socket path is limited to
// about 104 bytes and t.TempDir on macOS is long.
func testAddr(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "fb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return filepath.Join(d, "s", "sock")
}
