// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
	"git.neels.dev/neelsani/malbox-cli/internal/report"
)

type searchFlags struct {
	sha, filename, label, verdict, state, from, to, after string
	limit, max                                            int
	all                                                   bool
}

func (s *searchFlags) add(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&s.sha, "sha", "", "sample SHA-256")
	f.StringVar(&s.filename, "filename", "", "filename contains (case-insensitive)")
	f.StringVar(&s.label, "label", "", "has this label")
	f.StringVar(&s.verdict, "verdict", "", "verdict label: benign, suspicious, malicious (or a family name)")
	f.StringVar(&s.state, "state", "", "queued, dispatched, running, completed, failed or cancelled")
	f.StringVar(&s.from, "from", "", "submitted at or after (RFC 3339 or YYYY-MM-DD)")
	f.StringVar(&s.to, "to", "", "submitted at or before (RFC 3339 or YYYY-MM-DD)")
	f.StringVar(&s.after, "after", "", "page cursor: jobs older than this job id")
	f.IntVar(&s.limit, "limit", 50, "jobs per page (server max 500)")
	f.BoolVar(&s.all, "all", false, "follow pages to the end (up to --max)")
	f.IntVar(&s.max, "max", 5000, "with --all: stop after this many jobs")
}

func parseDate(s string, end bool) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.ParseInLocation("2006-01-02", s, time.Local)
	if err != nil {
		return time.Time{}, usageErr("bad date %q: use RFC 3339 or YYYY-MM-DD", s)
	}
	if end {
		t = t.Add(24*time.Hour - time.Second)
	}
	return t, nil
}

func (s *searchFlags) filter(mine bool) (api.JobFilter, error) {
	f := api.JobFilter{SHA: s.sha, Filename: s.filename, Label: s.label, Verdict: s.verdict, State: s.state, After: s.after, Limit: s.limit, Mine: mine}
	var err error
	if f.From, err = parseDate(s.from, false); err != nil {
		return f, err
	}
	if f.To, err = parseDate(s.to, true); err != nil {
		return f, err
	}
	if s.limit < 1 || s.limit > 500 {
		return f, usageErr("--limit must be 1..500")
	}
	if s.sha != "" && !isSHA256(strings.ToLower(s.sha)) {
		return f, usageErr("--sha must be a SHA-256")
	}
	switch s.state {
	case "", "queued", "dispatched", "running", "completed", "failed", "cancelled":
	default:
		return f, usageErr("--state must be queued, dispatched, running, completed, failed or cancelled")
	}
	return f, nil
}

func (a *app) runSearch(cmd *cobra.Command, s *searchFlags, mine bool) error {
	if err := a.noCSV("search"); err != nil {
		return err
	}
	f, err := s.filter(mine)
	if err != nil {
		return err
	}
	var c *api.Client
	if mine {
		if c, err = a.cl(); err == nil && !c.HasKey() {
			return fmt.Errorf("'mine' lists your own jobs and needs an API key: run 'malbox login'")
		}
	} else {
		c, err = a.cl()
	}
	if err != nil {
		return err
	}
	var all []api.Job
	for {
		jobs, err := c.Jobs(cmd.Context(), f)
		if err != nil {
			return err
		}
		all = append(all, jobs...)
		if !s.all || len(jobs) < f.Limit || len(all) >= s.max {
			if len(jobs) == f.Limit && !s.all && a.outFormat() == "table" {
				defer a.errf("more: --after %s (or --all)", jobs[len(jobs)-1].ID)
			}
			break
		}
		f.After = jobs[len(jobs)-1].ID
	}
	if len(all) > s.max && s.all {
		all = all[:s.max]
	}
	return a.emitJobs(all, false)
}

func (a *app) searchCmd() *cobra.Command {
	var s searchFlags
	cmd := &cobra.Command{
		Use:   "search",
		Short: "Search public jobs (GET /v1/jobs)",
		Long: `Lists jobs newest first, filtered by sample SHA-256, filename, label,
verdict, state and submission date. Pages hold --limit jobs; --after
<last id> is the next page, --all follows every page. Works without an API
key.`,
		Example: `  malbox search --verdict malicious --from 2026-12-01
  malbox search --filename invoice --state completed --limit 100
  malbox search --label eval --all --format jsonl | jq -r .id`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return a.runSearch(cmd, &s, false) },
	}
	s.add(cmd)
	return cmd
}

func (a *app) mineCmd() *cobra.Command {
	var s searchFlags
	cmd := &cobra.Command{
		Use:     "mine",
		Short:   "Your own jobs (GET /v1/jobs?mine=1); needs an API key",
		Example: `  malbox mine --state running`,
		Args:    noArgs,
		RunE:    func(cmd *cobra.Command, args []string) error { return a.runSearch(cmd, &s, true) },
	}
	s.add(cmd)
	return cmd
}

// HashResult is `malbox hash` for one sample.
type HashResult struct {
	SHA256 string `json:"sha256"`
	// Stored is whether the server has the bytes; null when the check failed.
	Stored *bool      `json:"stored"`
	Size   int64      `json:"size,omitempty"`
	Jobs   []api.Job  `json:"jobs"`
	Intel  *api.Intel `json:"intel,omitempty"`
}

func (a *app) hashCmd() *cobra.Command {
	var intel bool
	var conc, limit int
	var failOn string
	cmd := &cobra.Command{
		Use:   "hash SHA256... | -",
		Short: "Look up samples: earlier analyses, whether the server has the bytes, intel",
		Long: `For each SHA-256: the jobs that analysed it (GET /v1/jobs?sha=), whether
the sample's bytes are stored (HEAD /v1/samples/{sha}; a stored sample
can be rerun without uploading), and with --intel the third-party verdicts
(GET /v1/samples/{sha}/intel). "-" reads hashes from stdin. --fail-on
checks the newest analysis of each.`,
		Example: `  malbox hash 536028af8222dd82c0e1992b333ecfb37193d0b37533c1d68831ba52ab76f2a6 --intel
  sha256sum samples/* | cut -d' ' -f1 | malbox hash - --format jsonl`,
		Args: minArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rank, err := failOnRank(failOn)
			if err != nil {
				return err
			}
			if err := a.noCSV("hash"); err != nil {
				return err
			}
			shas, err := a.readArgs(args)
			if err != nil {
				return err
			}
			for i, s := range shas {
				shas[i] = strings.ToLower(s)
				if !isSHA256(shas[i]) {
					return usageErr("%q is not a SHA-256 (the server indexes samples by SHA-256 only)", s)
				}
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			res := make([]*HashResult, len(shas))
			errs := forEach(cmd.Context(), len(shas), conc, func(ctx context.Context, i int) error {
				r := &HashResult{SHA256: shas[i]}
				jobs, err := c.Jobs(ctx, api.JobFilter{SHA: shas[i], Limit: limit})
				if err != nil {
					return err
				}
				r.Jobs = jobs
				if r.Jobs == nil {
					r.Jobs = []api.Job{}
				}
				if stored, size, err := c.SampleExists(ctx, shas[i]); err == nil {
					r.Stored, r.Size = &stored, size
				} else if ctx.Err() != nil {
					return err
				} else {
					a.progress("%s: couldn't check storage: %s", shas[i], a.redact(err.Error()))
				}
				if intel {
					if in, err := c.Intel(ctx, shas[i]); err == nil {
						r.Intel = in
					} else if !api.IsStatus(err, 404) {
						return err
					}
				}
				res[i] = r
				return nil
			})
			var ok []HashResult
			var latest []api.Job
			for i, r := range res {
				if errs[i] == nil && r != nil {
					ok = append(ok, *r)
					if len(r.Jobs) > 0 {
						latest = append(latest, r.Jobs[0])
					}
				}
			}
			if a.outFormat() == "table" {
				a.hashTable(ok, intel)
			} else if len(shas) == 1 && len(ok) == 1 && a.outFormat() == "json" {
				if err := a.emitOne(ok[0]); err != nil {
					return err
				}
			} else if err := emitList(a, ok); err != nil {
				return err
			}
			if err := a.summarize(shas, errs); err != nil {
				return err
			}
			return verdictExit(rank, latest)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&intel, "intel", false, "also ask the third-party intel providers")
	f.IntVar(&conc, "concurrency", 4, "lookups at once")
	f.IntVar(&limit, "limit", 20, "analyses listed per sample")
	f.StringVar(&failOn, "fail-on", "", "exit 3 if a sample's newest verdict is at least malicious|suspicious")
	return cmd
}

func (a *app) hashTable(rs []HashResult, intel bool) {
	st := a.style()
	if len(rs) == 1 {
		r := rs[0]
		stored := "no"
		if r.Stored == nil {
			stored = "unknown"
		} else if *r.Stored {
			stored = "yes"
			if r.Size > 0 {
				stored += " (" + report.Bytes(r.Size) + "; rerun without uploading)"
			}
		}
		fmt.Fprintf(a.env.Stdout, "%s %s\n  stored   %s\n  analyses %d\n", st.Bold("Sample"), r.SHA256, stored, len(r.Jobs))
		if len(r.Jobs) > 0 {
			fmt.Fprintln(a.env.Stdout)
			a.jobsTable(r.Jobs)
		}
		if r.Intel != nil {
			fmt.Fprintln(a.env.Stdout)
			report.RenderIntel(a.env.Stdout, r.Intel, st)
		}
		return
	}
	tw := a.table()
	fmt.Fprintln(tw, "SHA256\tSTORED\tANALYSES\tLATEST VERDICT\tLATEST JOB")
	for _, r := range rs {
		v, id := st.Dim("-"), "-"
		if len(r.Jobs) > 0 {
			v, id = st.Verdict(r.Jobs[0].Verdict), r.Jobs[0].ID
		}
		stored := "?"
		if r.Stored != nil {
			stored = fmt.Sprint(*r.Stored)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", r.SHA256, stored, len(r.Jobs), v, id)
	}
	tw.Flush()
}
