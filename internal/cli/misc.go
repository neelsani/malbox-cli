// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
	"git.neels.dev/neelsani/malbox-cli/internal/config"
)

func (a *app) initCmd() *cobra.Command {
	var keyStdin, noVerify bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Store a pasted API key (and API origin) in the config file",
		Long: `Run 'malbox login' to sign in with the browser, or paste a key here, e.g.
for CI or a machine without a browser.

Asks for your API key (input hidden) and saves it, with --api if given, to
<user config dir>/malbox/config.json, readable only by you (0600). The key
is checked against the server first (GET /v1/auth/me) unless --no-verify.

API keys look like mbx_<12 hex>_<secret>. Ask the operator for one; you
can list and revoke your keys on the web UI's account page.

MALBOX_API_KEY and MALBOX_API override the file; MALBOX_CONFIG moves it.`,
		Example: `  malbox init
  pass show malbox | malbox init --key-stdin`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := a.settings()
			if err != nil {
				return err
			}
			var key string
			switch {
			case keyStdin || !a.env.StdinTTY:
				line, err := bufio.NewReader(a.env.Stdin).ReadString('\n')
				if err != nil && line == "" {
					return usageErr("no key on stdin")
				}
				key = line
			default:
				if a.env.ReadSecret == nil {
					return usageErr("no terminal to read the key from; use --key-stdin")
				}
				fmt.Fprint(a.env.Stderr, "API key (mbx_…): ")
				key, err = a.env.ReadSecret()
				fmt.Fprintln(a.env.Stderr)
				if err != nil {
					return err
				}
			}
			key = strings.TrimSpace(key)
			if !api.ValidKey(key) {
				return usageErr("that isn't a malbox API key (mbx_<12 hex>_<secret>)")
			}
			// the key is known from here on: redact it from any error
			r.APIKey = key
			base := r.API
			c, err := api.New(base, key)
			if err != nil {
				return err
			}
			if a.env.Transport != nil {
				c.HTTP.Transport = a.env.Transport
			}
			a.client = c
			if !noVerify {
				me, err := c.Me(cmd.Context())
				if err != nil {
					return fmt.Errorf("checking the key: %w", err)
				}
				if !me.Authenticated || me.User == nil {
					return errors.New("the server doesn't accept that key")
				}
				fmt.Fprintf(a.env.Stderr, "signed in as %s\n", me.User.GithubLogin)
			}
			f, err := config.Load(r.Path)
			if err != nil {
				return err
			}
			f.APIKey = key
			if a.api != "" {
				f.API = a.api
			}
			if err := config.Save(r.Path, f); err != nil {
				return err
			}
			fmt.Fprintf(a.env.Stdout, "saved key %s… to %s\n", api.KeyPrefix(key), r.Path)
			if a.env.Getenv("MALBOX_API_KEY") != "" {
				fmt.Fprintln(a.env.Stderr, "note: MALBOX_API_KEY is set and overrides the stored key")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&keyStdin, "key-stdin", false, "read the key from stdin")
	cmd.Flags().BoolVar(&noVerify, "no-verify", false, "don't check the key with the server")
	return cmd
}

func (a *app) whoamiCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Who the API key signs in as (GET /v1/auth/me)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.noCSV("whoami"); err != nil {
				return err
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			r, _ := a.settings()
			if !c.HasKey() {
				return errors.New("no API key: run 'malbox login' (or 'malbox init', or set MALBOX_API_KEY)")
			}
			me, err := c.Me(cmd.Context())
			if err != nil {
				return err
			}
			if !me.Authenticated || me.User == nil {
				return errors.New("the server doesn't accept the API key")
			}
			out := map[string]any{
				"login": me.User.GithubLogin, "name": me.User.Name, "user_id": me.User.ID,
				"key_prefix": c.KeyPrefix(), "key_source": string(r.KeySource), "api": c.Base(),
			}
			if a.outFormat() != "table" {
				return a.emitOne(out)
			}
			tw := a.table()
			fmt.Fprintf(tw, "user\t%s\n", me.User.GithubLogin)
			if me.User.Name != "" {
				fmt.Fprintf(tw, "name\t%s\n", me.User.Name)
			}
			fmt.Fprintf(tw, "user id\t%d\n", me.User.ID)
			fmt.Fprintf(tw, "key\t%s… (from the %s)\n", c.KeyPrefix(), r.KeySource)
			fmt.Fprintf(tw, "api\t%s\n", c.Base())
			return tw.Flush()
		},
	}
}

// Profile is a guest profile and the nodes that serve it.
type Profile struct {
	Name      string   `json:"name"`
	Nodes     []string `json:"nodes"`
	FreeSlots int      `json:"free_slots"`
	MaxSlots  int      `json:"max_slots"`
}

func (a *app) profilesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "profiles",
		Short: "Guest profiles the online nodes offer (GET /v1/nodes)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.noCSV("profiles"); err != nil {
				return err
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			nodes, err := c.Nodes(cmd.Context())
			if err != nil {
				return err
			}
			byName := map[string]*Profile{}
			for _, n := range nodes {
				for _, p := range n.Profiles {
					pr := byName[p]
					if pr == nil {
						pr = &Profile{Name: p}
						byName[p] = pr
					}
					pr.Nodes = append(pr.Nodes, n.ID)
					pr.FreeSlots += n.FreeSlots
					pr.MaxSlots += n.MaxSlots
				}
			}
			out := make([]Profile, 0, len(byName))
			for _, p := range byName {
				out = append(out, *p)
			}
			sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
			if a.outFormat() != "table" {
				return emitList(a, out)
			}
			if len(out) == 0 {
				fmt.Fprintln(a.env.Stdout, "no nodes online")
				return nil
			}
			tw := a.table()
			fmt.Fprintln(tw, "PROFILE\tFREE/MAX SLOTS\tNODES")
			for _, p := range out {
				def := ""
				if p.Name == DefaultProfile {
					def = " (default)"
				}
				fmt.Fprintf(tw, "%s%s\t%d/%d\t%s\n", p.Name, def, p.FreeSlots, p.MaxSlots, strings.Join(p.Nodes, ", "))
			}
			return tw.Flush()
		},
	}
}

func (a *app) configCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "config",
		Short: "What the server offers (GET /v1/config) and the local settings",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.noCSV("config"); err != nil {
				return err
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			r, _ := a.settings()
			cfg, raw, err := c.Config(cmd.Context())
			if err != nil {
				return err
			}
			if a.outFormat() != "table" {
				return a.emitOne(map[string]any{
					"server": raw,
					"local":  map[string]any{"api": c.Base(), "api_source": r.APISource, "key_prefix": c.KeyPrefix(), "key_source": r.KeySource, "config_file": r.Path},
				})
			}
			tw := a.table()
			fmt.Fprintf(tw, "api\t%s (%s)\n", c.Base(), r.APISource)
			key := "none (reads only; 'malbox login' to submit)"
			if c.HasKey() {
				key = c.KeyPrefix() + "… (" + string(r.KeySource) + ")"
			}
			fmt.Fprintf(tw, "api key\t%s\n", key)
			fmt.Fprintf(tw, "config file\t%s\n", r.Path)
			fmt.Fprintf(tw, "sign-in\t%v (required to submit: %v)\n", cfg.Auth.Enabled, cfg.Auth.Required)
			fmt.Fprintf(tw, "turnstile\t%v (API keys skip it)\n", cfg.Turnstile.Enabled)
			if cfg.Intel != nil {
				fmt.Fprintf(tw, "intel\t%v %s\n", cfg.Intel.Enabled, strings.Join(cfg.Intel.Providers, ", "))
			}
			if cfg.APIKeys != nil {
				fmt.Fprintf(tw, "api keys\t%v\n", cfg.APIKeys.Enabled)
			}
			return tw.Flush()
		},
	}
}
