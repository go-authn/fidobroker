// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/go-mswin/svc"
	"github.com/spf13/cobra"
)

func init() {
	supervise = superviseService
	extraCommands = append(extraCommands, serviceCommands...)
}

// superviseService runs fn as the Windows service (under the Service Control
// Manager) or in the console (Ctrl+C). The SCM is told the service is running
// once ready is called, that is once the listener is up. svc.Run returns the
// handler's error even after a requested stop, while the SCM is told exit code
// 0: the error is logged here so it is not lost.
func superviseService(ctx context.Context, fn func(ctx context.Context, ready func()) error) error {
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
				fmt.Fprintf(os.Stderr, "fidobrokerd: stopping: %v\n", err)
			}
			return nil
		}
		return err
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "fidobrokerd: %v\n", err)
	}
	return err
}

var serviceCommands = []func() *cobra.Command{
	installCmd,
	func() *cobra.Command {
		return &cobra.Command{
			Use: "uninstall", Short: "Remove the Windows service", Args: cobra.NoArgs, SilenceUsage: true,
			RunE: func(*cobra.Command, []string) error { return svc.Uninstall(serviceName, 30*time.Second) },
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
			RunE: func(*cobra.Command, []string) error { return svc.Stop(serviceName, 30*time.Second) },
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
documented fallback.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			exe, err := os.Executable()
			if err != nil {
				return err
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
