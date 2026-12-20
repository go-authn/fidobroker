// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import "testing"

// This file sorts before the other tests on purpose: when the guard it holds
// is gone, every test that logs would crash the binary, and this one must be
// the one that reports it.

// logWithoutPanic logs one line and fails by an assertion, not a crash of the
// test binary, when the logger cannot take it.
func logWithoutPanic(t *testing.T, logf func(string, ...any)) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("logging panicked: %v", r)
		}
	}()
	logf("refused: %s", "x")
}

// Off a Windows service there is no event log and no error: the lines go to
// stderr, without a warning.
func TestNoEventLogMeansStderr(t *testing.T) {
	swap(t, &openEventLog, func() (sink, func(), error) { return nil, func() {}, nil })
	var errb safeBuf
	logf, closeLog := newLogf(&errb)
	defer closeLog()
	logWithoutPanic(t, logf)
	if got := errb.String(); got != "refused: x\n" {
		t.Fatalf("stderr = %q", got)
	}
}
