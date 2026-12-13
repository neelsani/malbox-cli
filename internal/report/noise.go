// SPDX-License-Identifier: Apache-2.0

package report

import (
	"regexp"
	"strings"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
)

// Windows' own background traffic, which the web UI hides by default
// (frontend lib/derive/noise.ts): a simplified copy. Background is never
// dropped from JSON output, only from the human summary unless --all.
var backgroundNames = []string{
	"msftconnecttest.com", "msftncsi.com",
	"windowsupdate.com", "update.microsoft.com", "mp.microsoft.com", "microsoft.map.fastly.net",
	"sls.microsoft.com", "login.live.com", "g.live.com", "config.edge.skype.com",
	"msedge.api.cdp.microsoft.com", "fs.microsoft.com", "settings-win.data.microsoft.com",
	"events.data.microsoft.com", "time.windows.com",
	"ocsp.digicert.com", "crl.microsoft.com",
	"bing.com", "bing.net",
}

var cdnNames = []*regexp.Regexp{
	regexp.MustCompile(`(^|\.)akamai\.net$`),
	regexp.MustCompile(`(^|\.)akamaiedge\.net$`),
	regexp.MustCompile(`(^|\.)akadns\.net$`),
	regexp.MustCompile(`(^|\.)edgekey\.net$`),
	regexp.MustCompile(`(^|\.)edgesuite\.net$`),
	regexp.MustCompile(`(^|\.)trafficmanager\.net$`),
	regexp.MustCompile(`(^|\.)fastly\.net$`),
	regexp.MustCompile(`(^|\.)([a-z0-9]{1,4}-)?azurefd\.net$`),
	regexp.MustCompile(`(^|\.)azureedge\.net$`),
	regexp.MustCompile(`(^|\.)([a-z0-9]{1,4}-)?msedge\.net$`),
}

var noisePorts = map[int64]bool{5355: true, 5353: true, 1900: true, 137: true, 138: true, 67: true, 68: true, 546: true, 547: true, 3702: true}

func normName(n string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
}

// BackgroundName reports whether a host name is Windows background
// traffic (or a CDN name, which here is only ever seen answering it).
func BackgroundName(name string) bool {
	n := normName(name)
	if n == "" {
		return false
	}
	for _, s := range backgroundNames {
		if n == s || strings.HasSuffix(n, "."+s) {
			return true
		}
	}
	for _, re := range cdnNames {
		if re.MatchString(n) {
			return true
		}
	}
	return false
}

// Background reports whether an event is OS background noise: network
// events for background names or service ports, and anything a process
// outside the sample's scope did.
func Background(e api.Event, scope *Scope) bool {
	switch e.Kind {
	case "net.dns":
		return BackgroundName(firstNonEmpty(e.Str("qname"), e.Str("name")))
	case "net.http":
		return BackgroundName(e.Str("host"))
	case "net.flow":
		// host-side flow records: no process, every packet exchange; the
		// guest's net.conn events say which process connected
		return true
	case "net.conn":
		if p, ok := e.Int("dport"); ok && noisePorts[p] {
			return true
		}
		if p, ok := e.Int("sport"); ok && noisePorts[p] {
			return true
		}
	case "image.load", "memdump.finding":
		return true
	}
	if scope != nil {
		if pid, ok := e.Int("pid"); ok && !scope.In(pid) && e.Kind != "proc.start" {
			return true
		}
		if e.Kind == "proc.start" && !e.Bool("scope", true) {
			return true
		}
	}
	return false
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
