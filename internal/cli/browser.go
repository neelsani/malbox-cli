// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"net/url"
	"os/exec"
	"runtime"
	"strings"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
)

// OpenBrowser opens u in the user's browser with the platform's opener,
// run directly, never through a shell.
func OpenBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// hasDisplay reports whether a browser could show up: never over SSH,
// otherwise always on macOS and Windows, elsewhere only under X11 or
// Wayland.
func hasDisplay(goos string, getenv func(string) string) bool {
	if getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != "" {
		return false
	}
	switch goos {
	case "darwin", "windows":
		return true
	}
	return getenv("DISPLAY") != "" || getenv("WAYLAND_DISPLAY") != ""
}

// openable reports whether raw is an http(s) URL on the API's origin, the
// only kind of URL from the server that login opens by itself.
func openable(c *api.Client, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" {
		return false
	}
	s := strings.ToLower(u.Scheme)
	return (s == "https" || s == "http") && c.SameOrigin(u)
}
