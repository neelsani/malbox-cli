// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
	"git.neels.dev/neelsani/malbox-cli/internal/report"
)

// emitOne writes one value as JSON (json and jsonl alike).
func (a *app) emitOne(v any) error {
	if a.outFormat() == "jsonl" {
		return writeJSONLine(a.env.Stdout, v)
	}
	enc := json.NewEncoder(a.env.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// emitList writes values: a JSON array, or one per line for jsonl.
func emitList[T any](a *app, items []T) error {
	if items == nil {
		items = []T{}
	}
	if a.outFormat() == "jsonl" {
		for _, it := range items {
			if err := writeJSONLine(a.env.Stdout, it); err != nil {
				return err
			}
		}
		return nil
	}
	return a.emitOne(items)
}

func writeJSONLine(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func (a *app) table() *tabwriter.Writer {
	return tabwriter.NewWriter(a.env.Stdout, 0, 4, 2, ' ', 0)
}

func (a *app) noCSV(cmd string) error {
	if a.outFormat() == "csv" {
		return usageErr("%s has no csv output", cmd)
	}
	return nil
}

// jobsTable prints jobs one per row.
func (a *app) jobsTable(jobs []api.Job) {
	st := a.style()
	tw := a.table()
	fmt.Fprintln(tw, "ID\tSTATE\tVERDICT\tSCORE\tPROFILE\tSUBMITTED\tNAME")
	for _, j := range jobs {
		score := "-"
		if j.Verdict != nil && j.Verdict.Label != "" {
			score = fmt.Sprint(j.Verdict.Score)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", j.ID, j.State, st.Verdict(j.Verdict), score, j.Profile,
			j.SubmittedAt.Local().Format("2006-01-02 15:04"), report.Trunc(report.Safe(j.Name()), 60))
	}
	tw.Flush()
}

// emitJobs writes jobs in the chosen format.
func (a *app) emitJobs(jobs []api.Job, single bool) error {
	switch a.outFormat() {
	case "table":
		a.jobsTable(jobs)
		return nil
	case "csv":
		return usageErr("jobs have no csv output")
	}
	if single && len(jobs) == 1 && a.outFormat() == "json" {
		return a.emitOne(jobs[0])
	}
	return emitList(a, jobs)
}

// readArgs expands "-" into whitespace-separated words read from stdin
// (blank lines and #-comments skipped).
func (a *app) readArgs(args []string) ([]string, error) {
	var out []string
	usedStdin := false
	for _, arg := range args {
		if arg != "-" {
			out = append(out, arg)
			continue
		}
		if usedStdin {
			continue
		}
		usedStdin = true
		if a.env.Stdin == nil {
			return nil, usageErr("'-' given but there is no stdin")
		}
		sc := bufio.NewScanner(a.env.Stdin)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			out = append(out, strings.Fields(line)...)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, usageErr("nothing to do: no arguments (stdin was empty)")
	}
	return out, nil
}

// forEach runs fn over n items with at most conc at once, stopping new
// work after the first error that isn't per-item (fn returns stop=true).
func forEach(ctx context.Context, n, conc int, fn func(ctx context.Context, i int) error) []error {
	if conc < 1 {
		conc = 1
	}
	errs := make([]error, n)
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for i := 0; i < n; i++ {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			errs[i] = ctx.Err()
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			errs[i] = fn(ctx, i)
			var ce *api.CapError
			if asCap(errs[i], &ce) {
				cancel() // the cap holds for every item that follows
			}
		}(i)
	}
	wg.Wait()
	return errs
}

func asCap(err error, ce **api.CapError) bool {
	if err == nil {
		return false
	}
	return errors.As(err, ce)
}

// summarize turns per-item errors into the command's error: the cap wins
// (exit 4), else the count of failures (exit 1).
func (a *app) summarize(items []string, errs []error) error {
	failed := 0
	var capErr *api.CapError
	for i, err := range errs {
		if err == nil {
			continue
		}
		failed++
		if asCap(err, &capErr) {
			continue
		}
		if err == context.Canceled && capErr != nil {
			continue
		}
		a.errf("malbox: %s: %s", items[i], a.redact(err.Error()))
	}
	if capErr != nil {
		return capErr
	}
	if failed > 0 {
		if len(items) == 1 {
			return silent(ExitError)
		}
		return &exitError{code: ExitError, err: fmt.Errorf("%d of %d failed", failed, len(items))}
	}
	return nil
}

// failOn parses --fail-on.
func failOnRank(s string) (int, error) {
	switch strings.ToLower(s) {
	case "":
		return 0, nil
	case "suspicious":
		return api.RankSuspicious, nil
	case "malicious":
		return api.RankMalicious, nil
	}
	return 0, usageErr("--fail-on must be malicious or suspicious")
}

// verdictExit is ExitVerdict when any job's verdict reaches the rank.
func verdictExit(rank int, jobs []api.Job) error {
	if rank == 0 {
		return nil
	}
	for _, j := range jobs {
		if j.Verdict.Rank() >= rank {
			return &exitError{code: ExitVerdict, err: fmt.Errorf("job %s verdict %s meets --fail-on", j.ID, j.Verdict.Label)}
		}
	}
	return nil
}

func parseDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	if n, err := parseInt(s); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	return time.ParseDuration(s)
}

func parseInt(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(s, "%d", &n)
	if err != nil || fmt.Sprint(n) != s {
		return 0, fmt.Errorf("not an integer: %q", s)
	}
	return n, nil
}
