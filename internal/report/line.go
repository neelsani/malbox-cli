// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
)

// Style colours terminal output (no colour when Color is false).
type Style struct{ Color bool }

func (s Style) wrap(code, t string) string {
	if !s.Color || t == "" {
		return t
	}
	return "\x1b[" + code + "m" + t + "\x1b[0m"
}

func (s Style) Bold(t string) string   { return s.wrap("1", t) }
func (s Style) Dim(t string) string    { return s.wrap("2", t) }
func (s Style) Red(t string) string    { return s.wrap("31", t) }
func (s Style) Yellow(t string) string { return s.wrap("33", t) }
func (s Style) Green(t string) string  { return s.wrap("32", t) }
func (s Style) Cyan(t string) string   { return s.wrap("36", t) }

// Verdict colours a verdict label by its class.
func (s Style) Verdict(v *api.Verdict) string {
	if v == nil || v.Label == "" {
		return s.Dim("-")
	}
	switch v.Rank() {
	case api.RankMalicious:
		return s.Red(v.Label)
	case api.RankSuspicious:
		return s.Yellow(v.Label)
	default:
		return s.Green(v.Label)
	}
}

// Severity colours a tag severity name.
func (s Style) Severity(sev int) string {
	n := api.SeverityName(sev)
	switch {
	case sev >= 4:
		return s.Red(n)
	case sev == 3:
		return s.Yellow(n)
	default:
		return s.Dim(n)
	}
}

// Safe makes attacker-controlled text safe for a terminal: control
// characters (escape sequences included) and bidi overrides become
// visible escapes.
func Safe(t string) string {
	if t == "" {
		return t
	}
	clean := true
	for _, r := range t {
		if unsafeRune(r) {
			clean = false
			break
		}
	}
	if clean {
		return t
	}
	var b strings.Builder
	for _, r := range t {
		if unsafeRune(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == ' ' || r == ' '
}

// Trunc cuts t to n runes with an ellipsis.
func Trunc(t string, n int) string {
	if n <= 0 {
		return t
	}
	r := []rune(t)
	if len(r) <= n {
		return t
	}
	return string(r[:n-1]) + "…"
}

// Line is a one-line, human description of an event.
func Line(e api.Event, scope *Scope) string {
	pidName := func(k string) string {
		pid, ok := e.Int(k)
		if !ok {
			return ""
		}
		if n := scope.Name(pid); n != "" {
			return fmt.Sprintf("%s[%d]", n, pid)
		}
		return fmt.Sprintf("pid %d", pid)
	}
	by := func() string {
		if s := pidName("pid"); s != "" {
			return " by " + s
		}
		return ""
	}
	f := e.Str
	var s string
	switch e.Kind {
	case "job.state":
		s = "state " + f("state")
		if r := f("reason"); r != "" {
			s += " (" + r + ")"
		}
	case "proc.start":
		img := firstNonEmpty(f("image"), f("path"))
		s = "start " + BaseName(img)
		if pid, ok := e.Int("pid"); ok {
			s += fmt.Sprintf("[%d]", pid)
		}
		if p := pidName("ppid"); p != "" {
			s += " from " + p
		}
		if c := f("cmdline"); c != "" {
			s += ": " + c
		} else if img != "" {
			s += ": " + img
		}
	case "proc.exit":
		s = "exit " + firstNonEmpty(pidName("pid"), BaseName(f("image")))
		if c, ok := e.Int("exit_code"); ok {
			s += fmt.Sprintf(" (code %d)", c)
		}
	case "proc.handle_open":
		s = fmt.Sprintf("open process %s access %s%s", firstNonEmpty(pidName("target_pid"), BaseName(f("target_image"))), f("access"), by())
	case "thread.inject":
		s = fmt.Sprintf("inject thread %s -> %s", firstNonEmpty(pidName("creator_pid"), BaseName(f("creator_image"))), firstNonEmpty(pidName("target_pid"), BaseName(f("target_image"))))
	case "image.load":
		s = "load " + f("image") + by()
	case "file.create", "file.write", "file.delete":
		s = strings.TrimPrefix(e.Kind, "file.") + " " + f("path")
		if n, ok := e.Int("bytes"); ok && e.Kind == "file.write" {
			s += fmt.Sprintf(" (%d bytes)", n)
		}
		s += by()
	case "file.rename":
		s = "rename " + f("from") + " -> " + f("to") + by()
	case "file.drop":
		s = "dropped " + firstNonEmpty(f("path"), f("name"))
		if n, ok := e.Int("size"); ok {
			s += " (" + Bytes(n) + ")"
		}
		if h := f("sha256"); h != "" {
			s += " sha256 " + h
		}
	case "registry.set":
		s = "set " + f("key")
		if v := f("value"); v != "" {
			s += ` \ ` + v
		}
		if d := f("data"); d != "" {
			s += " = " + d
		}
		s += by()
	case "registry.delete":
		s = "delete " + f("key") + by()
	case "mutex.create":
		s = "mutex " + firstNonEmpty(f("name"), f("mutex")) + by()
	case "net.dns":
		s = "dns " + firstNonEmpty(f("qname"), f("name"))
		if t := f("qtype"); t != "" {
			s += " " + t
		}
		if e.Bool("qr", false) {
			s += " answer"
			if a := f("answers"); a != "" {
				s += " " + a
			}
		}
	case "net.http":
		s = "http " + strings.ToUpper(firstNonEmpty(f("method"), "GET")) + " " + firstNonEmpty(f("scheme"), "http") + "://" + f("host") + f("path")
	case "net.conn":
		s = fmt.Sprintf("%s %s %s:%s%s", firstNonEmpty(f("op"), "connect"), f("proto"), f("dst"), f("dport"), by())
	case "net.flow":
		s = fmt.Sprintf("flow %s %s:%s -> %s:%s", f("proto"), f("src"), f("sport"), f("dst"), f("dport"))
	case "dump.taken":
		s = "dump " + f("name") + " (" + f("reason") + ")"
	case "memdump.finding":
		s = "memory " + f("plugin") + ": " + f("summary")
	case "yara.match":
		s = "yara " + f("rule")
		if h := firstNonEmpty(f("source_sha256"), f("sha256")); h != "" {
			s += " on " + shortHash(h)
		} else if a := f("artifact"); a != "" {
			s += " on " + a
		}
		if e.Bool("goodware", false) {
			s += " (low confidence: also matches clean binaries)"
		}
	case "suricata.alert":
		s = fmt.Sprintf("suricata [%s] %s %s:%s -> %s:%s", f("severity"), f("signature"), f("src_ip"), f("src_port"), f("dest_ip"), f("dest_port"))
	case "config.extracted":
		s = "config " + firstNonEmpty(f("family"), "?")
		if c := listOf(e.Fields["c2"]); len(c) > 0 {
			s += " c2 " + strings.Join(c, ", ")
		}
	case "verdict":
		var v api.Verdict
		if b, err := json.Marshal(e.Fields["verdict"]); err == nil {
			_ = json.Unmarshal(b, &v)
		}
		if v.Label == "" {
			v.Label, v.Score = f("label"), int(num(e.Fields["score"]))
		}
		s = fmt.Sprintf("verdict %s (score %d)", v.Label, v.Score)
	case "artifact":
		s = "artifact " + f("kind") + " " + f("name")
		if n, ok := e.Int("size"); ok {
			s += " (" + Bytes(n) + ")"
		}
	case "screenshot":
		s = "screenshot"
	default:
		b, _ := json.Marshal(e.Fields)
		s = e.Kind + " " + string(b)
	}
	return Safe(s)
}

func num(v any) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return 0
}

// listOf reads a string list, or the values of a string map, or a string.
func listOf(v any) []string {
	var out []string
	switch t := v.(type) {
	case string:
		if t != "" {
			out = append(out, t)
		}
	case []any:
		for _, x := range t {
			out = append(out, listOf(x)...)
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, x := range listOf(t[k]) {
				out = append(out, x)
			}
		}
	case float64:
		out = append(out, fmt.Sprint(t))
	}
	return out
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// Bytes is a byte count for people.
func Bytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
