// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"unicode"

	"github.com/go-authn/ownerlisten"
)

// maxLogLine bounds one log line, in bytes.
const maxLogLine = 400

// sink receives the daemon's log lines. The default writes them to stderr; the
// Windows service build, once the Service Control Manager has started it,
// writes them to the Application event log instead, since a service has no
// stderr anybody reads.
type sink func(level slog.Level, line string)

// openEventLog returns the event-log sink and its closer, or a nil sink when
// the process does not log there (every system but a Windows service).
var openEventLog = func() (sink, func(), error) { return nil, func() {}, nil }

// newLogf returns the printf-style logger of the daemon and its closer. Every
// line is cleaned by cleanLine first, wherever it goes.
func newLogf(stderr io.Writer) (func(format string, a ...any), func()) {
	s, closer, err := openEventLog()
	if err != nil {
		fmt.Fprintf(stderr, "warning: the event log cannot be opened, logging to stderr: %s\n", cleanLine(err.Error()))
		s = nil
	}
	if s == nil {
		return func(format string, a ...any) {
			fmt.Fprintln(stderr, cleanLine(fmt.Sprintf(format, a...)))
		}, func() {}
	}
	return func(format string, a ...any) {
		s(slog.LevelWarn, cleanLine(fmt.Sprintf(format, a...)))
	}, closer
}

// cleanLine makes s fit for a log: control characters become spaces, a string
// SID is replaced (it names an account), and the result is at most maxLogLine
// bytes. The daemon never logs a PIN, a PIN token, a credential id or a user
// name; this is the net under that rule for what an operating-system error or
// a peer-supplied string might still carry.
func cleanLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = redactSIDs(s)
	if len(s) > maxLogLine {
		s = strings.ToValidUTF8(s[:maxLogLine], "") + " [truncated]"
	}
	return s
}

// redactSIDs replaces every "S-1-" followed by digits and dashes with "<sid>".
func redactSIDs(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		i := strings.Index(s, "S-1-")
		if i < 0 {
			break
		}
		b.WriteString(s[:i])
		j := i + len("S-1-")
		for j < len(s) && (s[j] == '-' || s[j] >= '0' && s[j] <= '9') {
			j++
		}
		b.WriteString("<sid>")
		s = s[j:]
	}
	b.WriteString(s)
	return b.String()
}

// firstLine is the first line of err's text: a recovered panic carries its
// stack after the message, and the stack names build paths and argument words.
func firstLine(err error) string {
	s, _, _ := strings.Cut(err.Error(), "\n")
	return s
}

// refusalText says why ownerlisten turned a connection away, in fixed words:
// the error itself names the peer.
func refusalText(err error) string {
	switch {
	case errors.Is(err, ownerlisten.ErrWrongPeer):
		return "the peer is not the allowed account"
	case errors.Is(err, ownerlisten.ErrUnidentified):
		return "the peer could not be identified"
	}
	return "the peer was refused"
}
