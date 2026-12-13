// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
	"git.neels.dev/neelsani/malbox-cli/internal/config"
	"git.neels.dev/neelsani/malbox-cli/internal/report"
)

func (a *app) loginCmd() *cobra.Command {
	var noBrowser, device bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in with your browser and store a new API key",
		Long: `Signs in through the web UI and saves the API key the server issues for
this computer, with --api if given, to <user config dir>/malbox/config.json,
readable only by you (0600).

By default login opens the sign-in page in your browser, where you approve
this computer; the browser then comes back to login on a one-off local
address (http://127.0.0.1:<port>/callback), and login trades the answer for
the key (OAuth authorization code with PKCE). Nothing to copy or type.

login signs in with a one-time code instead (OAuth device authorization,
RFC 8628): it prints the code and a URL to open on any device. It does so
with --device, with --no-browser (the URL isn't opened either), without a
display (over SSH, or no DISPLAY or WAYLAND_DISPLAY on Linux and the BSDs),
and when the browser sign-in can't start or no answer comes back within 2
minutes.

The browser opens only pages on the API's own origin. The key is never
printed: 'malbox whoami' shows its prefix and 'malbox logout' revokes it.
For CI, paste a key with 'malbox init' or set MALBOX_API_KEY.`,
		Example: `  malbox login
  malbox login --device
  malbox login --no-browser
  malbox login --api https://malbox.example.org`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.noCSV("login"); err != nil {
				return err
			}
			r, err := a.settings()
			if err != nil {
				return err
			}
			// signing in needs no key: never send a stored one
			c, err := a.newClient(r.API, "")
			if err != nil {
				return err
			}
			if c.Plaintext() {
				return fmt.Errorf("refusing to sign in over plain HTTP to %s: the new API key would travel in the clear; use https", c.Base())
			}
			ctx := cmd.Context()
			host, _ := os.Hostname()
			save := func(g *api.DeviceGrant) error { return a.saveGrant(r, g) }
			display := hasDisplay(runtime.GOOS, a.env.Getenv)
			var grant *api.DeviceGrant
			browse := !noBrowser && display && a.env.OpenBrowser != nil
			switch {
			case device:
				a.errf("Signing in with a one-time code (--device).")
			case noBrowser:
				a.errf("Signing in with a one-time code (--no-browser).")
			case !display:
				a.errf("Signing in with a one-time code (no display to open a browser on).")
			case a.env.OpenBrowser == nil:
				a.errf("Signing in with a one-time code (no browser to open).")
			default:
				grant, err = a.loopbackLogin(ctx, c, host, save)
				var fb *loopbackFallback
				if !errors.As(err, &fb) {
					if err != nil {
						return err
					}
					return a.announce(r, c, grant)
				}
				a.errf("%s; sign in with a one-time code instead:", fb.reason)
				browse = browse && fb.reopen
			}
			grant, err = a.deviceLogin(ctx, c, host, browse)
			if err != nil {
				return err
			}
			if err := save(grant); err != nil {
				return err
			}
			return a.announce(r, c, grant)
		},
	}
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "sign in with a one-time code and print the URL instead of opening a browser")
	cmd.Flags().BoolVar(&device, "device", false, "sign in with a one-time code (device flow) instead of a browser redirect")
	return cmd
}

// deviceLogin is the device flow (RFC 8628): it shows the one-time code,
// opens the verification page when browse allows, and polls for the key.
func (a *app) deviceLogin(ctx context.Context, c *api.Client, host string, browse bool) (*api.DeviceGrant, error) {
	da, err := c.StartDevice(ctx, "malbox-cli", host)
	if err != nil {
		return nil, err
	}
	a.errf("First copy your one-time code: %s", report.Safe(da.UserCode))
	if !openable(c, da.VerificationURI) {
		a.errf("warning: the sign-in page %s isn't on the API's origin %s; make sure you trust it", report.Safe(da.VerificationURI), c.Base())
	}
	target := da.VerificationURIComplete
	if target == "" {
		target = da.VerificationURI
	}
	switch {
	case browse && openable(c, target):
		a.errf("Opening %s in your browser…", report.Safe(target))
		if err := a.env.OpenBrowser(target); err != nil {
			a.errf("couldn't open a browser (%v); open %s yourself", err, report.Safe(da.VerificationURI))
		}
	case browse:
		a.errf("not opening %s: it isn't on the API's origin %s", report.Safe(target), c.Base())
		fallthrough
	default:
		a.errf("Then open: %s", report.Safe(da.VerificationURI))
	}
	a.errf("Waiting for you to approve this sign-in…")
	return a.pollDevice(ctx, c, da)
}

// saveGrant stores the grant's key, and --api if given, in the config
// file. Both sign-in flows end here.
func (a *app) saveGrant(r *config.Resolved, grant *api.DeviceGrant) error {
	key := grant.APIKey
	// the key is known from here on: redact it from any error
	r.APIKey = key
	if !api.ValidKey(key) {
		return errors.New("the server's answer holds no valid API key; nothing was saved")
	}
	f, err := config.Load(r.Path)
	if err != nil {
		return err
	}
	f.APIKey = key
	if a.api != "" {
		f.API = a.api
	}
	return config.Save(r.Path, f)
}

// announce reports a saved sign-in, never the key itself.
func (a *app) announce(r *config.Resolved, c *api.Client, grant *api.DeviceGrant) error {
	key := grant.APIKey
	login := grant.User.GithubLogin
	a.errf("signed in as %s", report.Safe(login))
	if a.env.Getenv("MALBOX_API_KEY") != "" {
		a.errf("note: MALBOX_API_KEY is set and overrides the stored key")
	}
	if a.outFormat() != "table" {
		return a.emitOne(map[string]any{
			"login": login, "user_id": grant.User.ID, "key_prefix": api.KeyPrefix(key),
			"api": c.Base(), "config_file": r.Path,
		})
	}
	fmt.Fprintf(a.env.Stdout, "saved key %s… to %s\n", api.KeyPrefix(key), r.Path)
	return nil
}

// pollDevice polls the token endpoint every interval (RFC 8628 §3.4)
// until the user approves or denies, or the code expires.
func (a *app) pollDevice(ctx context.Context, c *api.Client, da *api.DeviceAuthorization) (*api.DeviceGrant, error) {
	interval := time.Duration(da.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	expires := time.Duration(da.ExpiresIn) * time.Second
	if expires <= 0 {
		expires = 10 * time.Minute
	}
	expired := errors.New("the one-time code expired before the sign-in was approved; nothing was saved. Run 'malbox login' again")
	start := time.Now()
	var waited time.Duration
	for {
		if err := a.sleep(ctx, interval); err != nil {
			return nil, fmt.Errorf("waiting for approval: %w", err)
		}
		// waited counts the sleeps, so injected sleeps expire the code too
		waited += interval
		if waited > expires || time.Since(start) > expires {
			return nil, expired
		}
		g, err := c.DeviceToken(ctx, da.DeviceCode)
		var de *api.DeviceError
		switch {
		case err == nil:
			return g, nil
		case !errors.As(err, &de):
			return nil, err
		case de.Code == api.DeviceAuthorizationPending:
		case de.Code == api.DeviceSlowDown:
			// RFC 8628 §3.5: 5 seconds more for this and every later poll
			interval += 5 * time.Second
			if d := time.Duration(de.Interval) * time.Second; d > interval {
				interval = d
			}
		case de.Code == api.DeviceAccessDenied:
			return nil, errors.New("the sign-in was denied in the browser; nothing was saved")
		case de.Code == api.DeviceExpiredToken:
			return nil, errors.New("the one-time code expired or was already used; nothing was saved. Run 'malbox login' again")
		}
	}
}

func (a *app) logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Revoke the stored API key and remove it from the config file",
		Long: `Revokes the API key stored in the config file on the server (DELETE
/v1/auth/key), then removes it from the file; the API origin stays. When the
server can't be reached the key is still removed locally, and logout says
so: revoke it on the web UI's account page.

MALBOX_API_KEY is left alone: unset it yourself.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.noCSV("logout"); err != nil {
				return err
			}
			r, err := a.settings()
			if err != nil {
				return err
			}
			envKey := a.env.Getenv("MALBOX_API_KEY") != ""
			f, err := config.Load(r.Path)
			if err != nil {
				return err
			}
			if f.APIKey == "" {
				if a.outFormat() != "table" {
					if err := a.emitOne(map[string]any{"logged_out": false, "config_file": r.Path}); err != nil {
						return err
					}
				} else {
					fmt.Fprintf(a.env.Stdout, "not logged in: no key stored in %s\n", r.Path)
				}
				if envKey {
					a.errf("note: MALBOX_API_KEY still supplies a key; logout doesn't touch it")
				}
				return nil
			}
			key := f.APIKey
			// redact the stored key, whichever key the settings resolved to
			r.APIKey = key
			prefix := api.KeyPrefix(key)
			already := false
			c, revokeErr := a.newClient(r.API, key)
			if revokeErr == nil {
				_, revokeErr = c.RevokeSelf(cmd.Context())
				if api.IsStatus(revokeErr, http.StatusUnauthorized) {
					already, revokeErr = true, nil
				}
			}
			f.APIKey = ""
			if err := config.Save(r.Path, f); err != nil {
				return err
			}
			if a.outFormat() != "table" {
				out := map[string]any{"logged_out": true, "key_prefix": prefix, "revoked": revokeErr == nil && !already, "already_revoked": already, "config_file": r.Path}
				if revokeErr != nil {
					out["revoke_error"] = a.redact(revokeErr.Error())
				}
				if err := a.emitOne(out); err != nil {
					return err
				}
			} else if already {
				fmt.Fprintf(a.env.Stdout, "logged out; key %s… was already revoked\n", prefix)
			} else if revokeErr == nil {
				fmt.Fprintf(a.env.Stdout, "logged out; revoked key %s…\n", prefix)
			} else {
				fmt.Fprintf(a.env.Stdout, "removed key %s… from %s\n", prefix, r.Path)
			}
			if revokeErr != nil {
				a.errf("warning: couldn't revoke key %s… on the server: %s; revoke it on the web UI's account page", prefix, a.redact(revokeErr.Error()))
			}
			if envKey {
				a.errf("note: MALBOX_API_KEY still supplies a key; logout doesn't touch it")
			}
			return nil
		},
	}
}
