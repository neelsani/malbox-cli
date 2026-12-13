// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/csv"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
)

// The web UI's order: network indicators, then host ones.
var iocOrder = []string{
	"domain", "ipv4", "ipv6", "url", "email", "network.onion", "cloud.metadata-host",
	"exfil.discord-webhook", "exfil.telegram-bot", "exfil.pastebin",
	"registry_key", "mutex", "file_path", "sha256", "md5", "sha1", "imphash", "pdb_path",
	"cert_thumbprint", "wallet.btc", "wallet.eth", "wallet.xmr",
}

func iocRank(kind string) int {
	for i, k := range iocOrder {
		if k == kind {
			return i
		}
	}
	return len(iocOrder)
}

// IOCs flattens a behavior report's indicators, in the web UI's order,
// optionally only of some kinds.
func IOCs(br *api.BehaviorReport, kinds []string) []api.IOC {
	var out []api.IOC
	for kind, list := range br.IOCs {
		for _, i := range list {
			if i.Kind == "" {
				i.Kind = kind
			}
			if strings.TrimSpace(i.Value) == "" || !api.MatchKind(i.Kind, kind, kinds) {
				continue
			}
			out = append(out, i)
		}
	}
	sort.SliceStable(out, func(a, b int) bool {
		ra, rb := iocRank(out[a].Kind), iocRank(out[b].Kind)
		if ra != rb {
			return ra < rb
		}
		if out[a].Kind != out[b].Kind {
			return out[a].Kind < out[b].Kind
		}
		return out[a].Value < out[b].Value
	})
	return out
}

// Static reports whether an indicator only came from static analysis
// (strings in the file), never from the run.
func Static(i api.IOC) bool {
	if len(i.Sources) == 0 {
		return false
	}
	for _, s := range i.Sources {
		if s != "static" && !strings.HasPrefix(s, "static.") {
			return false
		}
	}
	return true
}

var formulaStart = regexp.MustCompile(`^[=+\-@\t\r]`)

// CSVCell keeps a cell from being read as a spreadsheet formula (every
// indicator can be attacker-controlled): a leading ' as the web UI does.
func CSVCell(v string) string {
	if formulaStart.MatchString(v) {
		return "'" + v
	}
	return v
}

// WriteIOCsCSV writes kind,value,hits,sources rows.
func WriteIOCsCSV(w io.Writer, iocs []api.IOC) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"kind", "value", "hits", "sources"}); err != nil {
		return err
	}
	for _, i := range iocs {
		if err := cw.Write([]string{CSVCell(i.Kind), CSVCell(i.Value), strconv.Itoa(i.Hits), CSVCell(strings.Join(i.Sources, " "))}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
