// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
	"git.neels.dev/neelsani/malbox-cli/internal/report"
)

func (a *app) jobCmd() *cobra.Command {
	var failOn string
	var conc int
	cmd := &cobra.Command{
		Use:   "job ID... | -",
		Short: "Show jobs' status and verdict (GET /v1/jobs/{id})",
		Example: `  malbox job 0dedfe7387dbde65-5af320e2a31f4346
  malbox search --label eval --format jsonl | jq -r .id | malbox job - --json`,
		Args: minArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rank, err := failOnRank(failOn)
			if err != nil {
				return err
			}
			ids, err := a.readArgs(args)
			if err != nil {
				return err
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			jobs := make([]*api.Job, len(ids))
			errs := forEach(cmd.Context(), len(ids), conc, func(ctx context.Context, i int) error {
				j, err := c.Job(ctx, ids[i])
				jobs[i] = j
				return err
			})
			ok := collect(jobs, errs)
			if err := a.emitJobs(ok, len(ids) == 1); err != nil {
				return err
			}
			if err := a.summarize(ids, errs); err != nil {
				return err
			}
			return verdictExit(rank, ok)
		},
	}
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit 3 if a verdict is at least malicious|suspicious")
	cmd.Flags().IntVar(&conc, "concurrency", 4, "requests at once")
	return cmd
}

func collect(jobs []*api.Job, errs []error) []api.Job {
	var out []api.Job
	for i, j := range jobs {
		if errs[i] == nil && j != nil {
			out = append(out, *j)
		}
	}
	return out
}

type waitOpts struct {
	interval time.Duration
	timeout  time.Duration
}

// waitJob polls a job until it is terminal.
func (a *app) waitJob(ctx context.Context, c *api.Client, id string, o waitOpts) (*api.Job, error) {
	var deadline time.Time
	if o.timeout > 0 {
		deadline = time.Now().Add(o.timeout)
	}
	last := ""
	for {
		j, err := c.Job(ctx, id)
		if err != nil {
			return nil, err
		}
		if j.State != last {
			a.progress("%s: %s", id, j.State)
			last = j.State
		}
		if j.Terminal() {
			return j, nil
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			return j, errTimeout
		}
		if err := a.sleep(ctx, o.interval); err != nil {
			return nil, err
		}
	}
}

var errTimeout = errors.New("timed out waiting")

// waitAll waits for every job and turns the outcome into an exit code:
// timeout 6, failed/cancelled 5, --fail-on 3.
func (a *app) waitAll(ctx context.Context, c *api.Client, ids []string, o waitOpts, conc, rank int) ([]api.Job, error) {
	jobs := make([]*api.Job, len(ids))
	errs := forEach(ctx, len(ids), conc, func(ctx context.Context, i int) error {
		j, err := a.waitJob(ctx, c, ids[i], o)
		jobs[i] = j
		return err
	})
	var timedOut, hard []string
	var hardErrs []error
	for i, err := range errs {
		switch {
		case err == nil:
		case errors.Is(err, errTimeout):
			timedOut = append(timedOut, ids[i])
		default:
			hard = append(hard, ids[i])
			hardErrs = append(hardErrs, err)
		}
	}
	var done []api.Job
	for _, j := range jobs {
		if j != nil {
			done = append(done, *j)
		}
	}
	if len(hard) > 0 {
		return done, a.summarize(hard, hardErrs)
	}
	if len(timedOut) > 0 {
		return done, &exitError{code: ExitTimeout, err: fmt.Errorf("timed out waiting for %s", strings.Join(timedOut, ", "))}
	}
	var failed []string
	for _, j := range done {
		if j.State == "failed" || j.State == "cancelled" {
			failed = append(failed, j.ID+" "+j.State)
		}
	}
	if len(failed) > 0 {
		return done, &exitError{code: ExitJobFailed, err: fmt.Errorf("job %s", strings.Join(failed, ", "))}
	}
	return done, verdictExit(rank, done)
}

func (a *app) waitCmd() *cobra.Command {
	var failOn string
	var conc int
	var interval, timeout string
	cmd := &cobra.Command{
		Use:   "wait ID... | -",
		Short: "Wait for jobs to finish, then print them",
		Long: `Polls each job (GET /v1/jobs/{id}) until it is completed, failed or
cancelled. Exit codes: 6 timed out, 5 a job failed or was cancelled,
3 a verdict met --fail-on.`,
		Example: `  malbox wait 0dedfe7387dbde65-5af320e2a31f4346 --fail-on malicious`,
		Args:    minArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rank, err := failOnRank(failOn)
			if err != nil {
				return err
			}
			o, err := parseWait(interval, timeout)
			if err != nil {
				return err
			}
			ids, err := a.readArgs(args)
			if err != nil {
				return err
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			jobs, werr := a.waitAll(cmd.Context(), c, ids, o, conc, rank)
			if err := a.emitJobs(jobs, len(ids) == 1); err != nil {
				return err
			}
			return werr
		},
	}
	f := cmd.Flags()
	f.StringVar(&failOn, "fail-on", "", "exit 3 if a verdict is at least malicious|suspicious")
	f.IntVar(&conc, "concurrency", 8, "jobs polled at once")
	f.StringVar(&interval, "interval", "5s", "poll interval")
	f.StringVar(&timeout, "timeout", "1h", "give up after this long (0: never)")
	return cmd
}

func parseWait(interval, timeout string) (waitOpts, error) {
	i, err := parseDuration(interval)
	if err != nil || i < time.Second {
		return waitOpts{}, usageErr("--interval must be a duration of at least 1s")
	}
	t, err := parseDuration(timeout)
	if err != nil || t < 0 {
		return waitOpts{}, usageErr("--timeout must be a duration")
	}
	return waitOpts{interval: i, timeout: t}, nil
}

// ---- follow ------------------------------------------------------------

type followOpts struct {
	kinds    []string
	all      bool
	interval time.Duration
	since    int64
}

// follow streams a job's events until it ends and returns the final job.
func (a *app) follow(ctx context.Context, c *api.Client, id string, o followOpts) (*api.Job, error) {
	j, err := c.Job(ctx, id)
	if err != nil {
		return nil, err
	}
	st := a.style()
	asJSON := a.outFormat() != "table"
	if !asJSON {
		fmt.Fprintf(a.env.Stdout, "%s %s  %s  %s\n", st.Bold("Following"), j.ID, report.Safe(j.Name()), st.Dim(c.WebURL(j.ID)))
	}
	scope := report.NewScope()
	var t0 time.Time
	hidden := 0
	err = c.Follow(ctx, id, o.since, o.interval, func(row api.EventRow) error {
		e := api.Normalize(row)
		scope.Add(e)
		if !api.MatchKind(e.Kind, row.Kind, o.kinds) {
			return nil
		}
		if !o.all && len(o.kinds) == 0 && report.Background(e, scope) {
			hidden++
			return nil
		}
		if asJSON {
			return writeJSONLine(a.env.Stdout, e)
		}
		if t0.IsZero() && !e.TS.IsZero() {
			t0 = e.TS
		}
		fmt.Fprintln(a.env.Stdout, a.timelineLine(e, scope, t0))
		return nil
	})
	if err != nil {
		return nil, err
	}
	if j, err = c.Job(ctx, id); err != nil {
		return nil, err
	}
	if !asJSON {
		line := fmt.Sprintf("%s %s", st.Bold("Ended"), j.State)
		if j.Reason != "" {
			line += " (" + report.Safe(j.Reason) + ")"
		}
		if j.Verdict != nil && j.Verdict.Label != "" {
			line += fmt.Sprintf("  verdict %s score %d", st.Verdict(j.Verdict), j.Verdict.Score)
		}
		if hidden > 0 {
			line += st.Dim(fmt.Sprintf("  (%d background events hidden; --all shows them)", hidden))
		}
		fmt.Fprintln(a.env.Stdout, line)
	}
	return j, nil
}

// timelineLine is "+mm:ss  kind  <indent>description".
func (a *app) timelineLine(e api.Event, scope *report.Scope, t0 time.Time) string {
	st := a.style()
	rel := "      "
	if !e.TS.IsZero() && !t0.IsZero() {
		d := e.TS.Sub(t0)
		if d < 0 {
			d = 0
		}
		rel = fmt.Sprintf("+%02d:%02d", int(d.Minutes()), int(d.Seconds())%60)
	}
	indent := ""
	if pid, ok := e.Int("pid"); ok && scope.In(pid) {
		indent = strings.Repeat("  ", scope.Depth(pid))
	}
	kind := fmt.Sprintf("%-16s", e.Kind)
	switch {
	case e.Kind == "verdict" || e.Kind == "yara.match" || e.Kind == "config.extracted" || e.Kind == "suricata.alert":
		kind = st.Yellow(kind)
	case e.Kind == "job.state":
		kind = st.Cyan(kind)
	case strings.HasPrefix(e.Kind, "proc."):
		kind = st.Bold(kind)
	}
	return fmt.Sprintf("%s  %s %s%s", st.Dim(rel), kind, indent, report.Line(e, scope))
}

func (a *app) followCmd() *cobra.Command {
	var failOn, interval, kinds string
	var all bool
	var since int64
	cmd := &cobra.Command{
		Use:   "follow ID",
		Short: "Stream a job's events live as a timeline",
		Long: `Polls the job's event feed (GET /v1/jobs/{id}/events) and prints each
event as it lands, indented under the process that caused it, until the job
ends. Windows background traffic, out-of-scope processes, image loads and
memory-dump rows are hidden unless --all (or --kind). With --json or when
piped, each event is a JSON line.`,
		Example: `  malbox follow 0dedfe7387dbde65-5af320e2a31f4346
  malbox follow ID --kind net.,proc.start
  malbox follow ID --json | jq -c 'select(.kind=="net.dns") | .fields.qname'`,
		Args: exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rank, err := failOnRank(failOn)
			if err != nil {
				return err
			}
			iv, err := parseDuration(interval)
			if err != nil || iv < 500*time.Millisecond {
				return usageErr("--interval must be at least 500ms")
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			j, err := a.follow(cmd.Context(), c, args[0], followOpts{kinds: splitList(kinds), all: all, interval: iv, since: since})
			if err != nil {
				return err
			}
			if j.State == "failed" || j.State == "cancelled" {
				return silent(ExitJobFailed)
			}
			return verdictExit(rank, []api.Job{*j})
		},
	}
	f := cmd.Flags()
	f.StringVar(&failOn, "fail-on", "", "exit 3 if the verdict is at least malicious|suspicious")
	f.StringVar(&kinds, "kind", "", "only these event kinds, comma separated (net.dns, net., proc.*, yara.match, …)")
	f.BoolVar(&all, "all", false, "include background and out-of-scope events")
	f.StringVar(&interval, "interval", "2s", "poll interval while nothing new arrives")
	f.Int64Var(&since, "since", 0, "start at this event offset")
	return cmd
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ---- events ------------------------------------------------------------

func (a *app) eventsCmd() *cobra.Command {
	var kinds string
	var all bool
	var since int64
	var limit int
	cmd := &cobra.Command{
		Use:   "events ID",
		Short: "List a job's events (GET /v1/jobs/{id}/events)",
		Long: `Lists the events recorded so far. --kind filters by kind: an exact kind
(net.dns), a prefix (net. or net*), or a raw feed kind (yara_hit,
telemetry.proc.start). The table hides background events unless --all or
--kind; JSON output keeps every row, in the server's shape.`,
		Example: `  malbox events ID --kind net.dns,net.http
  malbox events ID --kind yara.match --json`,
		Args: exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.noCSV("events"); err != nil {
				return err
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			var rows []api.EventRow
			if since > 0 || limit > 0 {
				p, err := c.Events(ctx, args[0], since, limit)
				if err != nil {
					return err
				}
				rows = p.Events
			} else if rows, _, err = c.AllEvents(ctx, args[0]); err != nil {
				return err
			}
			filters := splitList(kinds)
			table := a.outFormat() == "table"
			scope := report.NewScope()
			var out []api.EventRow
			var t0 time.Time
			hidden := 0
			for _, r := range rows {
				e := api.Normalize(r)
				scope.Add(e)
				if !api.MatchKind(e.Kind, r.Kind, filters) {
					continue
				}
				if table {
					if !all && len(filters) == 0 && report.Background(e, scope) {
						hidden++
						continue
					}
					if t0.IsZero() {
						t0 = e.TS
					}
					fmt.Fprintln(a.env.Stdout, a.timelineLine(e, scope, t0))
					continue
				}
				out = append(out, r)
			}
			if table {
				if hidden > 0 {
					a.errf("(%d background events hidden; --all shows them)", hidden)
				}
				return nil
			}
			return emitList(a, out)
		},
	}
	f := cmd.Flags()
	f.StringVar(&kinds, "kind", "", "only these kinds, comma separated")
	f.BoolVar(&all, "all", false, "include background events in the table")
	f.Int64Var(&since, "since", 0, "first event offset (one page)")
	f.IntVar(&limit, "limit", 0, "at most this many events (one page; server max 5000)")
	return cmd
}
