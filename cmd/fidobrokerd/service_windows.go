// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/go-mswin/svc"
	"github.com/spf13/cobra"
)

func init() {
	supervise = superviseService
	openEventLog = openServiceEventLog
	extraCommands = append(extraCommands, serviceCommands...)
}

// openServiceEventLog opens the Application event log, source "fidobroker"
// (svc.Install registers it), when the process runs under the Service Control
// Manager; in a console it returns no sink and the lines go to stderr.
func openServiceEventLog() (sink, func(), error) {
	under, err := svc.IsService()
	if err != nil || !under {
		return nil, func() {}, err
	}
	h, err := svc.NewEventLogHandler(serviceName, nil)
	if err != nil {
		return nil, func() {}, err
	}
	lg := slog.New(h)
	return func(level slog.Level, line string) {
		lg.Log(context.Background(), level, line)
	}, func() { h.Close() }, nil
}

// superviseService runs fn as the Windows service (under the Service Control
// Manager) or in the console (Ctrl+C). The SCM is told the service is running
// once ready is called, that is once the listener is up. svc.Run returns the
// handler's error even after a requested stop, while the SCM is told exit code
// 0: the error is logged through logf so it is not lost. Only the first line
// of the error is logged: a recovered panic carries its goroutine stack, which
// names build paths and argument words.
func superviseService(ctx context.Context, logf func(string, ...any), fn func(ctx context.Context, ready func()) error) error {
	err := svc.Run(serviceName, func(hctx context.Context, ready func()) error {
		// A cancelled parent context (tests) stops the handler too.
		hctx, cancel := context.WithCancel(hctx)
		defer cancel()
		go func() {
			select {
			case <-ctx.Done():
				cancel()
			case <-hctx.Done():
			}
		}()
		err := fn(hctx, ready)
		if err != nil && hctx.Err() != nil {
			// The listener was closed to stop: not a failure.
			if !errors.Is(err, context.Canceled) {
				logf("stopping: %s", firstLine(err))
			}
			return nil
		}
		return err
	})
	if err != nil {
		logf("service ended: %s", firstLine(err))
	}
	return err
}

// stopTimeout is how long stop and uninstall wait for the service to stop.
const stopTimeout = 30 * time.Second

var serviceCommands = []func() *cobra.Command{
	installCmd,
	func() *cobra.Command {
		return &cobra.Command{
			Use: "uninstall", Short: "Remove the Windows service", Args: cobra.NoArgs, SilenceUsage: true,
			RunE: func(*cobra.Command, []string) error {
				return stopFailure("uninstall", stopTimeout, svc.Uninstall(serviceName, stopTimeout))
			},
		}
	},
	func() *cobra.Command {
		return &cobra.Command{
			Use: "start", Short: "Start the Windows service", Args: cobra.NoArgs, SilenceUsage: true,
			RunE: func(*cobra.Command, []string) error { return svc.Start(serviceName) },
		}
	},
	func() *cobra.Command {
		return &cobra.Command{
			Use: "stop", Short: "Stop the Windows service", Args: cobra.NoArgs, SilenceUsage: true,
			RunE: func(*cobra.Command, []string) error {
				return stopFailure("stop", stopTimeout, svc.Stop(serviceName, stopTimeout))
			},
		}
	},
}

func installCmd() *cobra.Command {
	var addr, allow, account string
	var rps []string
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install the Windows service (administrators only)",
		Long: `Installs the service "fidobroker" with the flags given here as its command
line. Only administrators and SYSTEM can start, stop or reconfigure it. The
account is the virtual account NT SERVICE\fidobroker by default; whether it can
open the FIDO HID device is untested, and --account localsystem is the
documented fallback.

--allow is required: there is no sensible default for the account that may
connect. The executable is registered where it sits, so it must be in a place
only SYSTEM, Administrators and TrustedInstaller can change (for example under
C:\Program Files): install refuses otherwise. That check is untested on a real
Windows host.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			if err := checkExecutable(exe); err != nil {
				return fmt.Errorf("refusing to install %s: %w", exe, err)
			}
			cfg, err := serviceConfig(exe, addr, allow, rps, account)
			if err != nil {
				return err
			}
			if err := svc.Install(cfg); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "fidobrokerd: service %s installed\n", serviceName)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&addr, "listen", "", "pipe name \\\\.\\pipe\\NAME")
	f.StringVar(&allow, "allow", "", "the only SID that may connect")
	f.StringArrayVar(&rps, "rp", nil, "relying party ID to allow (repeatable; at least one)")
	f.StringVar(&account, "account", "virtual", "service account: virtual (NT SERVICE\\fidobroker) or localsystem")
	return cmd
}
