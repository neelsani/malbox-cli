// SPDX-License-Identifier: Apache-2.0

// Package cli is the malbox command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
	"git.neels.dev/neelsani/malbox-cli/internal/config"
	"git.neels.dev/neelsani/malbox-cli/internal/report"
)

// Exit codes.
const (
	ExitOK        = 0 // success
	ExitError     = 1 // an error (network, API, file)
	ExitUsage     = 2 // bad command line
	ExitVerdict   = 3 // a verdict met --fail-on
	ExitCap       = 4 // the API key's daily submission cap is reached
	ExitJobFailed = 5 // a waited-on job ended failed or cancelled
	ExitTimeout   = 6 // waiting gave up before the job finished
)

// Version is set at build time (-ldflags "-X …/cli.Version=v1.2.3").
var Version = ""

// Env is the process's surroundings, injectable for tests.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	StdinTTY       bool
	StdoutTTY      bool
	StderrTTY      bool
	// ReadSecret reads a line from the terminal without echo.
	ReadSecret func() (string, error)
	// Sleep replaces the poll waits (tests).
	Sleep func(ctx context.Context, d time.Duration) error
	// Transport replaces the HTTP transport (tests).
	Transport http.RoundTripper
	// OpenBrowser opens a URL in the user's browser ('malbox login');
	// nil never opens one, and login prints the URL instead.
	OpenBrowser func(url string) error
	// Listen opens the local listener the browser comes back to ('malbox
	// login'); nil is net.Listen.
	Listen func(network, addr string) (net.Listener, error)
	// LoopbackTimeout is how long 'malbox login' waits for the browser
	// before falling back to a one-time code; 0 is 2 minutes.
	LoopbackTimeout time.Duration
}

type app struct {
	env    Env
	format string
	json   bool
	api    string
	verb   bool
	color  bool

	resolved *config.Resolved
	client   *api.Client

	// errMu serializes stderr: the login callback logs from its own
	// goroutine.
	errMu sync.Mutex
}

// exitError carries an exit code.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return ""
	}
	return e.err.Error()
}
func (e *exitError) Unwrap() error { return e.err }

func usageErr(format string, args ...any) error {
	return &exitError{code: ExitUsage, err: fmt.Errorf(format, args...)}
}

// silent is an exit code with nothing more to say.
func silent(code int) error { return &exitError{code: code} }

// Run runs the CLI and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Getenv == nil {
		env.Getenv = os.Getenv
	}
	a := &app{env: env}
	root := a.root()
	root.SetArgs(args)
	root.SetIn(env.Stdin)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return ExitOK
	}
	code := ExitError
	var ee *exitError
	var ce *api.CapError
	switch {
	case errors.As(err, &ee):
		code = ee.code
	case errors.As(err, &ce):
		code = ExitCap
	case isCobraUsage(err):
		code = ExitUsage
	}
	if msg := err.Error(); msg != "" {
		fmt.Fprintf(env.Stderr, "malbox: %s\n", a.redact(msg))
		if h := hint(err, a); h != "" {
			fmt.Fprintf(env.Stderr, "        %s\n", h)
		}
		if code == ExitUsage && isCobraUsage(err) {
			fmt.Fprintln(env.Stderr, "        run 'malbox --help' for usage")
		}
	}
	return code
}

func isCobraUsage(err error) bool {
	m := err.Error()
	for _, p := range []string{"unknown command", "unknown flag", "unknown shorthand flag", "flag needs an argument", "invalid argument", "accepts ", "requires at least", "requires at most", "required flag"} {
		if strings.Contains(m, p) {
			return true
		}
	}
	return false
}

// hint adds a next step to some errors.
func hint(err error, a *app) string {
	var e *api.Error
	if !errors.As(err, &e) {
		return ""
	}
	switch {
	case e.Status == http.StatusUnauthorized && a.client != nil && a.client.HasKey():
		return "the API key is invalid or revoked; run 'malbox login' (or 'malbox init' with a new key)"
	case e.Status == http.StatusUnauthorized:
		return "this needs an API key: run 'malbox login' (or 'malbox init', or set MALBOX_API_KEY)"
	case e.Status == http.StatusNotFound && e.Path == "/v1/device/code":
		return "this server has no browser sign-in; paste a key from the web UI's account page with 'malbox init'"
	case e.Status == http.StatusForbidden && strings.Contains(strings.ToLower(e.Message), "turnstile"):
		return "anonymous submissions need a browser challenge (Turnstile); submit with an API key: 'malbox login'"
	}
	return ""
}

func (a *app) redact(s string) string {
	if a.resolved != nil {
		s = api.Redact(s, a.resolved.APIKey)
	}
	if k := a.env.Getenv("MALBOX_API_KEY"); k != "" {
		s = api.Redact(s, k)
	}
	return s
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use:   "malbox",
		Short: "Command-line client for the malbox malware sandbox",
		Long: `malbox submits samples to the malbox sandbox (` + api.DefaultBase + `),
follows their analyses live, and reads reports, indicators and artifacts.

Reading public reports and searching works without an API key. Submitting
needs one: run 'malbox login' to sign in with your browser, or paste a key
with 'malbox init' (e.g. for CI). MALBOX_API_KEY and MALBOX_API override the
stored settings.

Output is a table on a terminal and JSON when piped; --json and
--format table|json|jsonl choose. Exit codes: 0 ok, 1 error, 2 usage,
3 verdict met --fail-on, 4 API key daily cap reached, 5 job failed or
cancelled, 6 timed out waiting.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			switch a.format {
			case "", "table", "json", "jsonl", "csv":
			default:
				return usageErr("--format must be table, json, jsonl or csv")
			}
			a.color = a.env.StdoutTTY && a.env.Getenv("NO_COLOR") == "" && a.env.Getenv("TERM") != "dumb"
			return nil
		},
	}
	root.SetFlagErrorFunc(func(c *cobra.Command, err error) error { return usageErr("%v", err) })
	pf := root.PersistentFlags()
	pf.BoolVar(&a.json, "json", false, "JSON output")
	pf.StringVar(&a.format, "format", "", "output format: table, json, jsonl (csv where noted)")
	pf.StringVar(&a.api, "api", "", "API origin (default $MALBOX_API, the config file, or "+api.DefaultBase+")")
	pf.BoolVarP(&a.verb, "verbose", "v", false, "log requests to stderr (never the API key)")

	root.AddCommand(
		a.loginCmd(), a.logoutCmd(), a.initCmd(), a.whoamiCmd(),
		a.submitCmd(), a.jobCmd(), a.waitCmd(), a.followCmd(),
		a.reportCmd(), a.eventsCmd(), a.iocsCmd(), a.artifactsCmd(), a.downloadCmd(),
		a.searchCmd(), a.mineCmd(), a.hashCmd(),
		a.rerunCmd(), a.analyzeChildCmd(),
		a.profilesCmd(), a.configCmd(), a.versionCmd(),
	)
	return root
}

// outFormat is the effective output format.
func (a *app) outFormat() string {
	switch {
	case a.format != "":
		return a.format
	case a.json:
		return "json"
	case a.env.StdoutTTY:
		return "table"
	default:
		return "json"
	}
}

func (a *app) style() report.Style { return report.Style{Color: a.color} }

// settings resolves the key and API origin.
func (a *app) settings() (*config.Resolved, error) {
	if a.resolved != nil {
		return a.resolved, nil
	}
	r, err := config.Resolve(a.env.Getenv, api.DefaultBase)
	if err != nil {
		return nil, err
	}
	if a.api != "" {
		r.API, r.APISource = a.api, "flag"
	}
	a.resolved = r
	return r, nil
}

// cl is the API client.
func (a *app) cl() (*api.Client, error) {
	if a.client != nil {
		return a.client, nil
	}
	r, err := a.settings()
	if err != nil {
		return nil, err
	}
	c, err := a.newClient(r.API, r.APIKey)
	if err != nil {
		return nil, err
	}
	a.client = c
	return c, nil
}

// newClient is a client for base and key with the app's transport,
// sleep and request log.
func (a *app) newClient(base, key string) (*api.Client, error) {
	c, err := api.New(base, key)
	if err != nil {
		return nil, err
	}
	c.UserAgent = "malbox-cli/" + version()
	if a.env.Transport != nil {
		c.HTTP.Transport = a.env.Transport
		c.Storage.Transport = a.env.Transport
	}
	if a.env.Sleep != nil {
		c.Sleep = a.env.Sleep
	}
	if a.verb {
		c.Log = func(format string, args ...any) {
			a.errf("%s", a.redact(fmt.Sprintf(format, args...)))
		}
	}
	return c, nil
}

// keyed is the client, refusing without an API key.
func (a *app) keyed(what string) (*api.Client, error) {
	c, err := a.cl()
	if err != nil {
		return nil, err
	}
	if !c.HasKey() {
		return nil, fmt.Errorf("%s needs an API key. Anonymous submissions must pass a Turnstile browser challenge, which a command line can't; an API key skips it. Run 'malbox login' (or 'malbox init', or set MALBOX_API_KEY)", what)
	}
	return c, nil
}

func (a *app) sleep(ctx context.Context, d time.Duration) error {
	if a.env.Sleep != nil {
		return a.env.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (a *app) errf(format string, args ...any) {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	fmt.Fprintf(a.env.Stderr, format+"\n", args...)
}

// progress writes a status line to stderr on a terminal only.
func (a *app) progress(format string, args ...any) {
	if a.env.StderrTTY {
		a.errf(format, args...)
	}
}

func version() string {
	if Version != "" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

func (a *app) versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the CLI version",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if a.outFormat() == "table" {
				fmt.Fprintf(a.env.Stdout, "malbox %s\n", version())
				return nil
			}
			return a.emitOne(map[string]string{"version": version()})
		},
	}
}

func noArgs(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usageErr("%s takes no arguments", cmd.Name())
	}
	return nil
}

func exactArgs(n int) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) != n {
			return usageErr("%s takes %d argument(s); usage: %s", cmd.Name(), n, cmd.UseLine())
		}
		return nil
	}
}

func minArgs(n int) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) < n {
			return usageErr("%s needs at least %d argument(s); usage: %s", cmd.Name(), n, cmd.UseLine())
		}
		return nil
	}
}
