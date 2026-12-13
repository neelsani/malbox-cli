// SPDX-License-Identifier: Apache-2.0

// Command malbox is a command-line client for the malbox sandbox API.
package main

import (
	"context"
	"os"
	"os/signal"

	"golang.org/x/term"

	"git.neels.dev/neelsani/malbox-cli/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	isTTY := func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }
	code := cli.Run(ctx, os.Args[1:], cli.Env{
		Stdin:       os.Stdin,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		Getenv:      os.Getenv,
		StdinTTY:    isTTY(os.Stdin),
		StdoutTTY:   isTTY(os.Stdout),
		StderrTTY:   isTTY(os.Stderr),
		OpenBrowser: cli.OpenBrowser,
		ReadSecret: func() (string, error) {
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			return string(b), err
		},
	})
	stop()
	os.Exit(code)
}
