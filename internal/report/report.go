// SPDX-License-Identifier: Apache-2.0

// Package report renders a malbox job for people: the summary of
// `malbox report`, the event timeline of `malbox follow` and `malbox
// events`, and indicator tables.
package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
)

// Input is everything a report draws on. Only Job is required.
type Input struct {
	Job       *api.Job
	Events    []api.Event
	Artifacts []api.Artifact
	Behavior  *api.BehaviorReport
	Config    *api.ConfigReport
	Intel     *api.Intel
	WebURL    string
	// All shows background and out-of-scope activity too.
	All bool
	// Notes are problems met while gathering (e.g. storage unreachable).
	Notes []string
}

type section struct {
	w     io.Writer
	st    Style
	empty bool
}

func (s *section) head(title string) {
	fmt.Fprintf(s.w, "\n%s\n", s.st.Bold(title))
}

func (s *section) line(format string, args ...any) {
	fmt.Fprintf(s.w, "  "+format+"\n", args...)
}

// Render writes the human summary.
func Render(w io.Writer, in Input, st Style) {
	s := &section{w: w, st: st}
	j := in.Job
	scope := NewScope()
	for _, e := range in.Events {
		scope.Add(e)
	}

	// ---- header --------------------------------------------------------
	fmt.Fprintf(w, "%s %s\n", st.Bold("Job"), j.ID)
	kv := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "  %-11s %s\n", k, v)
		}
	}
	if j.Kind == "url" {
		kv("url", Safe(j.URL))
	} else {
		kv("file", Safe(j.Filename))
		kv("sha256", j.SampleSHA)
		if j.SampleSize > 0 {
			kv("size", Bytes(j.SampleSize))
		}
	}
	state := j.State
	if j.Reason != "" {
		state += " (" + Safe(j.Reason) + ")"
	}
	kv("state", state)
	kv("profile", j.Profile)
	kv("network", j.Network)
	if j.TimeoutSecs > 0 {
		kv("timeout", fmt.Sprintf("%ds", j.TimeoutSecs))
	}
	kv("submitted", j.SubmittedAt.Local().Format(time.RFC3339))
	if j.EndedAt != nil {
		kv("ended", j.EndedAt.Local().Format(time.RFC3339))
	}
	if len(j.Labels) > 0 {
		kv("labels", Safe(strings.Join(j.Labels, ", ")))
	}
	if j.ParentJobID != "" {
		kv("parent", j.ParentJobID)
	}
	if j.Submitter != nil {
		kv("submitter", Safe(j.Submitter.Name))
	}
	kv("web", in.WebURL)

	// ---- verdict ---------------------------------------------------------
	v := j.Verdict
	if in.Behavior != nil && (v == nil || v.Label == "") {
		v = &in.Behavior.Verdict
	}
	s.head("Verdict")
	if v == nil || v.Label == "" {
		if j.Terminal() {
			s.line("none")
		} else {
			s.line("pending (%s)", j.State)
		}
	} else {
		line := fmt.Sprintf("%s  score %d/100", st.Verdict(v), v.Score)
		if v.MaxSeverity != "" {
			line += "  max severity " + v.MaxSeverity
		}
		s.line("%s", line)
		if fam := families(v, in); len(fam) > 0 {
			s.line("family: %s", Safe(strings.Join(fam, ", ")))
		}
		if v.Signature != "" {
			s.line("signature: %s", Safe(v.Signature))
		}
	}

	renderTags(s, in, v)
	renderYARA(s, in)
	renderConfig(s, in)
	renderNetwork(s, in, scope)
	renderDropped(s, in)
	renderProcs(s, in, scope)
	renderIOCs(s, in)
	renderIntel(s, in)
	renderArtifacts(s, in)

	for _, n := range in.Notes {
		fmt.Fprintf(w, "\n%s %s\n", st.Yellow("note:"), n)
	}
}

func families(v *api.Verdict, in Input) []string {
	seen := map[string]bool{}
	var out []string
	add := func(f string) {
		if f != "" && !seen[strings.ToLower(f)] {
			seen[strings.ToLower(f)] = true
			out = append(out, f)
		}
	}
	for _, f := range v.Families {
		add(f)
	}
	if v.Rank() == api.RankMalicious && !strings.EqualFold(v.Label, "malicious") {
		add(v.Label)
	}
	for _, e := range in.Events {
		if e.Kind == "config.extracted" {
			add(e.Str("family"))
		}
	}
	if in.Config != nil {
		for _, f := range in.Config.Aggregate.Families {
			add(f)
		}
	}
	return out
}

func renderTags(s *section, in Input, v *api.Verdict) {
	if in.Behavior != nil && len(in.Behavior.Tags) > 0 {
		tags := append([]api.Tag(nil), in.Behavior.Tags...)
		sort.SliceStable(tags, func(i, j int) bool { return tags[i].Severity > tags[j].Severity })
		s.head(fmt.Sprintf("Behavior (%d tags)", len(tags)))
		for _, t := range tags {
			line := fmt.Sprintf("%-8s %s", s.st.Severity(t.Severity), Safe(firstNonEmpty(t.Title, t.ID)))
			if len(t.MITREIDs) > 0 {
				line += s.st.Dim("  [" + strings.Join(t.MITREIDs, ", ") + "]")
			}
			if t.Hits > 1 {
				line += s.st.Dim(fmt.Sprintf("  x%d", t.Hits))
			}
			s.line("%s", line)
			if ev := dedupe(t.Evidence); len(ev) > 0 && !in.All {
				shown := ev
				if len(shown) > 3 {
					shown = shown[:3]
				}
				for _, e := range shown {
					s.line("         %s", s.st.Dim(Trunc(Safe(e), 110)))
				}
				if len(ev) > 3 {
					s.line("         %s", s.st.Dim(fmt.Sprintf("… %d more", len(ev)-3)))
				}
			} else {
				for _, e := range ev {
					s.line("         %s", s.st.Dim(Safe(e)))
				}
			}
		}
		return
	}
	if ids := v.TagIDs(); len(ids) > 0 {
		s.head(fmt.Sprintf("Behavior (%d tags)", len(ids)))
		for _, id := range ids {
			s.line("%s", Safe(id))
		}
	}
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// artifactNames maps a sha256 to a description of what it is: the
// sample, a dropped file's name, an artifact kind.
func artifactNames(in Input) map[string]string {
	m := map[string]string{}
	for _, a := range in.Artifacts {
		m[strings.ToLower(a.SHA256)] = a.Kind
	}
	for _, e := range in.Events {
		h := strings.ToLower(e.Str("sha256"))
		if h == "" {
			continue
		}
		switch e.Kind {
		case "file.drop", "artifact":
			if n := e.Str("name"); n != "" {
				m[h] = firstNonEmpty(e.Str("kind"), "file") + " " + n
			}
		}
	}
	if in.Job.SampleSHA != "" {
		m[strings.ToLower(in.Job.SampleSHA)] = "sample " + in.Job.Filename
	}
	return m
}

func renderYARA(s *section, in Input) {
	type hit struct {
		rule     string
		goodware bool
		on       []string
	}
	names := artifactNames(in)
	var hits []*hit
	byRule := map[string]*hit{}
	for _, e := range in.Events {
		if e.Kind != "yara.match" {
			continue
		}
		r := e.Str("rule")
		h := byRule[r]
		if h == nil {
			h = &hit{rule: r, goodware: true}
			byRule[r] = h
			hits = append(hits, h)
		}
		// a rule is low confidence only if every hit was flagged goodware
		h.goodware = h.goodware && e.Bool("goodware", false)
		on := firstNonEmpty(e.Str("source_sha256"), e.Str("sha256"))
		desc := e.Str("artifact")
		if on != "" {
			desc = firstNonEmpty(names[strings.ToLower(on)], "artifact") + " (" + shortHash(on) + ")"
		}
		if desc != "" && !contains(h.on, desc) {
			h.on = append(h.on, desc)
		}
	}
	if len(hits) == 0 {
		return
	}
	sort.SliceStable(hits, func(i, j int) bool { return !hits[i].goodware && hits[j].goodware })
	low := 0
	for _, h := range hits {
		if h.goodware {
			low++
		}
	}
	title := fmt.Sprintf("YARA (%d rules", len(hits))
	if low > 0 {
		title += fmt.Sprintf(", %d low confidence", low)
	}
	s.head(title + ")")
	for _, h := range hits {
		rule := Safe(h.rule)
		if h.goodware {
			rule = s.st.Dim(rule + "  (low confidence: also matches clean binaries; not scored)")
		} else {
			rule = s.st.Bold(rule)
		}
		s.line("%s", rule)
		if len(h.on) > 0 {
			s.line("  on %s", Safe(strings.Join(h.on, ", ")))
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func renderConfig(s *section, in Input) {
	type cfg struct {
		family string
		c2     []string
		source string
		note   string
	}
	var cfgs []cfg
	for _, e := range in.Events {
		if e.Kind != "config.extracted" {
			continue
		}
		c := cfg{family: e.Str("family"), c2: listOf(e.Fields["c2"]), source: e.Str("source_sha256")}
		if raw, ok := e.Fields["raw"].(map[string]any); ok {
			if n, ok := raw["note"].(string); ok {
				c.note = n
			}
		}
		cfgs = append(cfgs, c)
	}
	if in.Config != nil {
		for _, f := range in.Config.Findings {
			cfgs = append(cfgs, cfg{family: f.Family, c2: append(f.C2, f.URLs...), source: f.Extractor})
		}
	}
	if len(cfgs) == 0 {
		return
	}
	s.head("Config extraction")
	names := artifactNames(in)
	for _, c := range cfgs {
		line := s.st.Bold(Safe(firstNonEmpty(c.family, "unknown family")))
		if c.source != "" {
			if n := names[strings.ToLower(c.source)]; n != "" {
				line += s.st.Dim("  from " + Safe(n))
			} else {
				line += s.st.Dim("  from " + Safe(shortHash(c.source)))
			}
		}
		s.line("%s", line)
		for _, x := range dedupe(c.c2) {
			s.line("  c2 %s", Safe(x))
		}
		if c.note != "" {
			s.line("  %s", s.st.Dim(Safe(c.note)))
		}
	}
}

type counted struct {
	key string
	n   int
}

type counter struct {
	order []string
	n     map[string]int
}

func (c *counter) add(k string) {
	if c.n == nil {
		c.n = map[string]int{}
	}
	if _, ok := c.n[k]; !ok {
		c.order = append(c.order, k)
	}
	c.n[k]++
}

func (c *counter) list() []counted {
	out := make([]counted, 0, len(c.order))
	for _, k := range c.order {
		out = append(out, counted{k, c.n[k]})
	}
	return out
}

func renderNetwork(s *section, in Input, scope *Scope) {
	var dns, http, tls, conns counter
	type alert struct {
		sig, cat, flow string
		sev, n         int
	}
	var alerts []*alert
	bySig := map[string]*alert{}
	hidden := 0
	for _, e := range in.Events {
		if !strings.HasPrefix(e.Kind, "net.") && e.Kind != "suricata.alert" {
			continue
		}
		if e.Kind != "suricata.alert" && e.Kind != "net.flow" && !in.All && Background(e, scope) {
			hidden++
			continue
		}
		switch e.Kind {
		case "net.dns":
			if e.Bool("qr", false) {
				continue
			}
			if n := normName(firstNonEmpty(e.Str("qname"), e.Str("name"))); n != "" {
				dns.add(n)
			}
		case "net.http":
			http.add(strings.ToUpper(firstNonEmpty(e.Str("method"), "GET")) + " " + firstNonEmpty(e.Str("scheme"), "http") + "://" + e.Str("host") + e.Str("path"))
			if e.Str("scheme") == "https" {
				tls.add(e.Str("host"))
			}
		case "net.conn":
			k := fmt.Sprintf("%s %s:%s", strings.ToLower(e.Str("proto")), e.Str("dst"), e.Str("dport"))
			if n := scope.Name(int64(num(e.Fields["pid"]))); n != "" {
				k += "  by " + n
			}
			conns.add(k)
		case "suricata.alert":
			raw, _ := e.Fields["raw"].(map[string]any)
			if t, ok := raw["tls"].(map[string]any); ok {
				if sni, ok := t["sni"].(string); ok && sni != "" {
					tls.add(sni)
				}
			}
			sig := e.Str("signature")
			a := bySig[sig]
			if a == nil {
				sev, _ := e.Int("severity")
				a = &alert{sig: sig, cat: e.Str("category"), sev: int(sev),
					flow: fmt.Sprintf("%s:%s -> %s:%s %s", e.Str("src_ip"), e.Str("src_port"), e.Str("dest_ip"), e.Str("dest_port"), e.Str("app_proto"))}
				bySig[sig] = a
				alerts = append(alerts, a)
			}
			a.n++
		}
	}
	if len(dns.order)+len(http.order)+len(tls.order)+len(conns.order)+len(alerts) == 0 && hidden == 0 {
		return
	}
	title := "Network"
	if hidden > 0 {
		title += fmt.Sprintf(" (%d background events hidden; --all shows them)", hidden)
	}
	s.head(title)
	list := func(name string, c counter, max int) {
		l := c.list()
		if len(l) == 0 {
			return
		}
		s.line("%s", s.st.Cyan(name))
		for i, x := range l {
			if max > 0 && i == max && !in.All {
				s.line("  %s", s.st.Dim(fmt.Sprintf("… %d more", len(l)-max)))
				break
			}
			n := ""
			if x.n > 1 {
				n = s.st.Dim(fmt.Sprintf("  x%d", x.n))
			}
			s.line("  %s%s", Trunc(Safe(x.key), 140), n)
		}
	}
	list("DNS", dns, 25)
	list("HTTP", http, 25)
	list("TLS", tls, 25)
	list("Connections", conns, 25)
	if len(alerts) > 0 {
		sort.SliceStable(alerts, func(i, j int) bool { return alerts[i].sev < alerts[j].sev })
		s.line("%s", s.st.Cyan("Suricata"))
		for _, a := range alerts {
			sev := fmt.Sprintf("sev %d", a.sev)
			if a.sev == 1 {
				sev = s.st.Red(sev)
			} else if a.sev == 2 {
				sev = s.st.Yellow(sev)
			}
			n := ""
			if a.n > 1 {
				n = s.st.Dim(fmt.Sprintf("  x%d", a.n))
			}
			s.line("  %s  %s%s", sev, Safe(a.sig), n)
			s.line("         %s", s.st.Dim(Safe(a.flow)))
		}
	}
}

func renderDropped(s *section, in Input) {
	type drop struct {
		name, path, sha string
		size            int64
	}
	var drops []drop
	seen := map[string]bool{}
	for _, e := range in.Events {
		if e.Kind != "file.drop" || (e.Str("kind") != "" && e.Str("kind") != "dropped-file") {
			continue
		}
		h := strings.ToLower(e.Str("sha256"))
		if seen[h+e.Str("path")] {
			continue
		}
		seen[h+e.Str("path")] = true
		seen[h] = true
		size, _ := e.Int("size")
		drops = append(drops, drop{name: e.Str("name"), path: e.Str("path"), sha: h, size: size})
	}
	for _, a := range in.Artifacts {
		if a.Kind == "dropped-file" && !seen[strings.ToLower(a.SHA256)] {
			drops = append(drops, drop{sha: a.SHA256, size: a.Size})
		}
	}
	if len(drops) == 0 {
		return
	}
	yara := map[string][]string{}
	for _, e := range in.Events {
		if e.Kind == "yara.match" && !e.Bool("goodware", false) {
			h := strings.ToLower(e.Str("source_sha256"))
			if !contains(yara[h], e.Str("rule")) {
				yara[h] = append(yara[h], e.Str("rule"))
			}
		}
	}
	s.head(fmt.Sprintf("Dropped files (%d)", len(drops)))
	for _, d := range drops {
		s.line("%s  %s  %s", d.sha, s.st.Dim(fmt.Sprintf("%9s", Bytes(d.size))), Safe(firstNonEmpty(d.path, d.name, "(name not recorded)")))
		if r := yara[d.sha]; len(r) > 0 {
			s.line("  yara: %s", Safe(strings.Join(r, ", ")))
		}
	}
}

func renderProcs(s *section, in Input, scope *Scope) {
	roots := scope.Tree(in.All)
	if len(roots) == 0 {
		return
	}
	s.head("Process tree")
	var walk func(p *Proc, prefix string, last, root bool)
	walk = func(p *Proc, prefix string, last, root bool) {
		branch, next := "", ""
		if !root {
			branch, next = "├─ ", "│  "
			if last {
				branch, next = "└─ ", "   "
			}
		}
		line := fmt.Sprintf("%s%s%s %s", prefix, branch, s.st.Bold(Safe(BaseName(p.Image))), s.st.Dim(fmt.Sprintf("[%d]", p.PID)))
		if p.Cmdline != "" {
			line += "  " + Trunc(Safe(p.Cmdline), 120)
		}
		s.line("%s", line)
		for i, c := range p.Children {
			walk(c, prefix+next, i == len(p.Children)-1, false)
		}
	}
	for _, r := range roots {
		walk(r, "", true, true)
	}
}

func renderIOCs(s *section, in Input) {
	if in.Behavior == nil || len(in.Behavior.IOCs) == 0 {
		return
	}
	kinds := make([]string, 0, len(in.Behavior.IOCs))
	total := 0
	for k, v := range in.Behavior.IOCs {
		if len(v) > 0 {
			kinds = append(kinds, k)
			total += len(v)
		}
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		parts = append(parts, fmt.Sprintf("%s %d", k, len(in.Behavior.IOCs[k])))
	}
	s.head(fmt.Sprintf("Indicators (%d)", total))
	s.line("%s", Safe(strings.Join(parts, " · ")))
	s.line("%s", s.st.Dim("malbox iocs "+in.Job.ID+" lists them"))
}

func renderIntel(s *section, in Input) {
	if in.Intel == nil || len(in.Intel.Providers) == 0 {
		return
	}
	s.head("Intel")
	var missing []string
	for _, p := range in.Intel.Providers {
		switch p.Status {
		case "ok":
			line := fmt.Sprintf("%-15s %s", p.Provider, firstNonEmpty(p.Verdict, "seen"))
			if p.Score != nil {
				line += fmt.Sprintf("  score %d", *p.Score)
			}
			if p.Family != "" {
				line += "  " + p.Family
			}
			s.line("%s", Safe(line))
			if p.WebURL != "" {
				s.line("%-15s %s", "", s.st.Dim(Safe(p.WebURL)))
			}
		case "analyzing":
			s.line("%-15s analyzing", p.Provider)
		case "not_found":
			missing = append(missing, p.Provider)
		case "error":
			s.line("%-15s %s", p.Provider, s.st.Dim("error: "+Safe(p.Error)))
		}
	}
	if len(missing) > 0 {
		s.line("%s", s.st.Dim("not known to: "+strings.Join(missing, ", ")))
	}
}

func renderArtifacts(s *section, in Input) {
	if len(in.Artifacts) == 0 {
		return
	}
	var c counter
	for _, a := range in.Artifacts {
		c.add(a.Kind)
	}
	parts := []string{}
	for _, x := range c.list() {
		parts = append(parts, fmt.Sprintf("%s %d", x.key, x.n))
	}
	s.head(fmt.Sprintf("Artifacts (%d)", len(in.Artifacts)))
	s.line("%s", strings.Join(parts, " · "))
	s.line("%s", s.st.Dim("malbox artifacts "+in.Job.ID+" lists them; malbox download "+in.Job.ID+" SHA256 fetches one"))
}

// RenderIntel writes only the intel section.
func RenderIntel(w io.Writer, intel *api.Intel, st Style) {
	renderIntel(&section{w: w, st: st}, Input{Intel: intel})
}
