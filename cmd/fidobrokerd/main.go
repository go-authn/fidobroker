// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

// Command fidobrokerd is the privileged FIDO broker daemon: it listens on a
// local endpoint only one account can reach and forwards the CTAP2 requests its
// policy allows to the first FIDO authenticator it finds.
//
//	fidobrokerd --listen /run/user/1000/fidobroker/broker.sock --rp example.org
//	fidobrokerd --listen \\.\pipe\fidobroker --allow S-1-5-21-1-2-3-1001 --rp example.org
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/go-authn/fido"
	"github.com/go-authn/fidobroker"
	"github.com/go-authn/ownerlisten"
	"github.com/spf13/cobra"
)

// osExit is replaced by tests.
var osExit = os.Exit

// openKey opens the authenticator; the per-OS files set it. Tests replace it.
var openKey = platformOpen

// listen is ownerlisten.Listen, replaceable by tests.
var listen = ownerlisten.Listen

func main() {
	if err := RootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "fidobrokerd:", err)
		osExit(1)
	}
}

// RootCmd builds the command.
func RootCmd() *cobra.Command {
	var (
		addr  string
		allow string
		rps   []string
	)
	cmd := &cobra.Command{
		Use:   "fidobrokerd",
		Short: "A narrow privileged broker for FIDO2 authenticators",
		Long: `fidobrokerd listens on a local endpoint that only one account can connect to
and forwards CTAP2 requests to a FIDO authenticator, after a default-deny
policy: MakeCredential and GetAssertion for the --rp relying parties with user
verification, GetNextAssertion, GetInfo, Selection, and the two ClientPIN
requests that obtain a token limited to those relying parties. Everything else
(setPIN, changePIN, Reset, credential management, ...) is refused.`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if addr == "" {
				return errors.New("--listen is required")
			}
			return run(cmd, addr, allow, rps)
		},
	}
	f := cmd.Flags()
	f.StringVar(&addr, "listen", "", "socket path (Unix) or pipe name \\\\.\\pipe\\NAME (Windows)")
	f.StringVar(&allow, "allow", "", "the only account that may connect: a uid or user name (Unix), a SID (Windows); default is the account running the daemon")
	f.StringArrayVar(&rps, "rp", nil, "relying party ID to allow, exact match (repeatable; at least one)")
	for _, mk := range extraCommands {
		cmd.AddCommand(mk())
	}
	return cmd
}

// run serves until the command's context ends or a termination signal arrives.
func run(cmd *cobra.Command, addr, allow string, rps []string) error {
	if len(rps) == 0 {
		return errors.New("at least one --rp is required: with none the broker could not sign anything")
	}
	pol, err := fidobroker.NewPolicy(rps...)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	logf, closeLog := newLogf(cmd.ErrOrStderr())
	defer closeLog()
	return supervise(ctx, logf, func(ctx context.Context, ready func()) error {
		if w := platformWarning(); w != "" {
			logf("warning: %s", w)
		}
		ln, err := listen(addr, ownerlisten.Options{
			Principal: allow,
			OnRefuse:  func(err error) { logf("refused connection: %s", refusalText(err)) },
		})
		if err != nil {
			return err
		}
		backend := &fidobroker.KeyBackend{Open: func(ctx context.Context) (*fido.Key, error) { return openKey(ctx) }}
		defer backend.Close()
		srv := &fidobroker.Server{Policy: pol, Backend: backend, Logf: logf}

		go func() {
			<-ctx.Done()
			ln.Close()
		}()
		fmt.Fprintf(cmd.OutOrStdout(), "fidobrokerd: listening on %s for %d relying party ID(s)\n", addr, len(rps))
		ready()
		return srv.Serve(ln)
	})
}

// supervise runs fn until the process is asked to stop. The default is a
// console: Ctrl+C or SIGTERM cancel the context. Windows replaces it with the
// Service Control Manager wrapper (service_windows.go), which reports through
// logf the error that would otherwise go to a stderr nobody reads.
var supervise = func(ctx context.Context, _ func(string, ...any), fn func(ctx context.Context, ready func()) error) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return fn(ctx, func() {})
}

// extraCommands are the subcommands a platform adds (the Windows service
// management ones).
var extraCommands []func() *cobra.Command
