// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
	"git.neels.dev/neelsani/malbox-cli/internal/report"
)

// DefaultProfile is the web UI's default guest.
const DefaultProfile = "windows-11-23h2"

type specFlags struct {
	profile, network, timeout, command, parent string
	labels                                     []string
	showSubmitter, shareSample, autoChildren   bool // shareSample: the deprecated no-op
}

func (s *specFlags) add(cmd *cobra.Command, withDefaults bool) {
	f := cmd.Flags()
	dflt := ""
	if withDefaults {
		dflt = DefaultProfile
	}
	f.StringVarP(&s.profile, "profile", "p", dflt, "guest profile (malbox profiles lists them)")
	f.StringVarP(&s.network, "network", "n", "", "network mode: isolated, simulated or internet (server default: simulated)")
	f.StringVarP(&s.timeout, "timeout", "t", "", "analysis run time, seconds or a duration (10s..30m; server default 120s)")
	f.StringArrayVarP(&s.labels, "label", "l", nil, "a label for the job (repeatable)")
	f.StringVar(&s.command, "command", "", "command line to run the sample with")
	f.BoolVar(&s.showSubmitter, "show-submitter", false, "show your name on the job's public page")
	// The server shares every submission's sample now; the flag stays,
	// hidden, so scripts that pass it keep working (spec says so).
	f.BoolVar(&s.shareSample, "share-sample", false, "no-op: every sample is shared")
	_ = f.MarkHidden("share-sample")
	f.BoolVar(&s.autoChildren, "auto-children", false, "queue every dropped executable as a child job")
	f.StringVar(&s.parent, "parent", "", "link the job to a parent job id")
}

func (s *specFlags) spec(cmd *cobra.Command) (api.Spec, error) {
	sp := api.Spec{
		Profile: s.profile, Network: s.network, Command: s.command, Labels: s.labels,
		ShowSubmitter: s.showSubmitter, AutoAnalyzeChildren: s.autoChildren,
		ParentJobID: s.parent,
	}
	if cmd.Flags().Changed("share-sample") {
		fmt.Fprintln(cmd.ErrOrStderr(), "--share-sample is deprecated and does nothing: every submitted sample is shared")
	}
	switch s.network {
	case "", "isolated", "simulated", "internet":
	default:
		return sp, usageErr("--network must be isolated, simulated or internet")
	}
	if s.timeout != "" {
		d, err := parseDuration(s.timeout)
		if err != nil || d < time.Second {
			return sp, usageErr("--timeout must be seconds or a duration")
		}
		sp.TimeoutSecs = int(d.Seconds())
	}
	if len(sp.Labels) > 16 {
		return sp, usageErr("at most 16 labels")
	}
	return sp, nil
}

type afterSubmit struct {
	wait, follow bool
	failOn       string
	waitTimeout  string
	interval     string
}

func (w *afterSubmit) add(cmd *cobra.Command) {
	f := cmd.Flags()
	f.BoolVarP(&w.wait, "wait", "w", false, "wait for the job(s) to finish")
	f.BoolVarP(&w.follow, "follow", "f", false, "stream the job's events until it finishes (one job)")
	f.StringVar(&w.failOn, "fail-on", "", "with --wait/--follow: exit 3 if a verdict is at least malicious|suspicious")
	f.StringVar(&w.waitTimeout, "wait-timeout", "1h", "with --wait: give up after this long")
	f.StringVar(&w.interval, "interval", "5s", "with --wait: poll interval")
}

// uploaders are the intel providers the server uploads a sample to when
// they don't know it (the backend's intel Submitters), with their names.
var uploaders = map[string]string{"virustotal": "VirusTotal", "triage": "Triage", "unpacme": "UnpacMe"}

// sharingNotice says once, on stderr, that the server shares submitted
// samples, naming the services from GET /v1/config: nothing when none is
// enabled, a general line when the config can't be read.
func (a *app) sharingNotice(ctx context.Context, c *api.Client) {
	cfg, _, err := c.Config(ctx)
	if err != nil {
		a.errf("note: submitted samples are shared with third-party services and are public there; don't upload confidential files")
		return
	}
	var names []string
	if cfg.Intel != nil && cfg.Intel.Enabled {
		for _, p := range cfg.Intel.Providers {
			if n, ok := uploaders[p]; ok {
				names = append(names, n)
			}
		}
	}
	if len(names) == 0 {
		return
	}
	a.errf("note: samples are shared publicly with %s; don't upload confidential files", andList(names))
}

// andList is "A", "A and B", "A, B and C".
func andList(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

// finish prints the submitted jobs, or waits/follows them.
func (a *app) finish(ctx context.Context, c *api.Client, w *afterSubmit, ids []string, submitted []api.Job, rank int) error {
	switch {
	case w.follow:
		if len(ids) != 1 {
			if err := a.emitJobs(submitted, false); err != nil {
				return err
			}
			return usageErr("--follow follows one job; use --wait for several")
		}
		j, err := a.follow(ctx, c, ids[0], followOpts{interval: 2 * time.Second})
		if err != nil {
			return err
		}
		if j.State == "failed" || j.State == "cancelled" {
			return silent(ExitJobFailed)
		}
		return verdictExit(rank, []api.Job{*j})
	case w.wait:
		o, err := parseWait(w.interval, w.waitTimeout)
		if err != nil {
			return err
		}
		jobs, werr := a.waitAll(ctx, c, ids, o, 8, rank)
		if err := a.emitJobs(jobs, len(ids) == 1); err != nil {
			return err
		}
		return werr
	}
	return a.emitJobs(submitted, len(submitted) == 1)
}

func (a *app) submitCmd() *cobra.Command {
	var sf specFlags
	var w afterSubmit
	var archive bool
	var password string
	var conc int
	cmd := &cobra.Command{
		Use:   "submit FILE... | -",
		Short: "Submit files for analysis (presigned upload)",
		Long: `Uploads each file and queues a job for it: POST /v1/jobs/presign, a PUT of
the bytes straight to storage with the signed headers, then
POST /v1/jobs/finalize with the upload ticket. Bytes the server already
has (same SHA-256) are not uploaded again. Files over 80 MiB go up in
parts (presign-multipart, finalize-multipart).

--archive uploads a zip/7z/rar and has the server expand it into one job
per Windows runnable inside (finalize-archive): at most 5 jobs, one of
your daily bulk slots. The server tries --password first, then infected,
malware, virus, password and no password.

Every submitted sample is shared: the server uploads it to the third-party
services it uses (VirusTotal, Triage) when they don't have it, and it is
public there. Don't submit confidential files.

Submitting needs an API key ('malbox login'). "-" reads file paths from
stdin, one per line.`,
		Example: `  malbox submit sample.exe
  malbox submit -p windows-10-22h2 -n internet -t 5m -l campaign:x sample.exe --wait
  malbox submit sample.exe --follow --fail-on malicious
  find drop/ -type f | malbox submit - --format jsonl
  malbox submit --archive --password infected bundle.zip`,
		Args: minArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rank, err := failOnRank(w.failOn)
			if err != nil {
				return err
			}
			if err := a.noCSV("submit"); err != nil {
				return err
			}
			spec, err := sf.spec(cmd)
			if err != nil {
				return err
			}
			if password != "" && !archive {
				return usageErr("--password goes with --archive")
			}
			paths, err := a.readArgs(args)
			if err != nil {
				return err
			}
			c, err := a.keyed("submitting")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			a.sharingNotice(ctx, c)
			if archive {
				return a.submitArchives(ctx, c, paths, password, spec, &w, rank)
			}
			jobs := make([]*api.Job, len(paths))
			errs := forEach(ctx, len(paths), conc, func(ctx context.Context, i int) error {
				j, err := a.submitOne(ctx, c, paths[i], spec)
				jobs[i] = j
				return err
			})
			submitted := collect(jobs, errs)
			ids := make([]string, 0, len(submitted))
			for _, j := range submitted {
				ids = append(ids, j.ID)
			}
			serr := a.summarize(paths, errs)
			if len(ids) == 0 {
				return serr
			}
			if err := a.finish(ctx, c, &w, ids, submitted, rank); err != nil {
				return err
			}
			return serr
		},
	}
	sf.add(cmd, true)
	w.add(cmd)
	f := cmd.Flags()
	f.BoolVar(&archive, "archive", false, "expand the archive server-side into one job per runnable")
	f.StringVar(&password, "password", "", "the archive's password (with --archive)")
	f.IntVar(&conc, "concurrency", 3, "uploads at once")
	cmd.AddCommand(a.submitURLCmd())
	return cmd
}

func (a *app) submitOne(ctx context.Context, c *api.Client, path string, spec api.Spec) (*api.Job, error) {
	up, err := api.Prepare(path)
	if err != nil {
		return nil, err
	}
	name := report.Safe(up.Filename)
	a.progress("%s: sha256 %s, %s", name, up.SHA256, report.Bytes(up.Size))
	j, err := c.SubmitFile(ctx, up, spec, api.UploadOptions{Progress: a.uploadProgress(name)})
	if err != nil {
		return nil, err
	}
	a.progress("%s: job %s  %s", name, j.ID, c.WebURL(j.ID))
	return j, nil
}

func (a *app) uploadProgress(name string) func(api.UploadEvent) {
	return func(e api.UploadEvent) {
		switch e.Stage {
		case "exists":
			a.progress("%s: already stored, skipping the upload", name)
		case "part":
			a.progress("%s: part %d/%d uploaded", name, e.Done, e.Total)
		case "put":
			a.progress("%s: uploaded", name)
		}
	}
}

func (a *app) submitArchives(ctx context.Context, c *api.Client, paths []string, password string, spec api.Spec, w *afterSubmit, rank int) error {
	type result struct {
		Archive string `json:"archive"`
		*api.ArchiveResult
	}
	var results []result
	var ids []string
	var jobs []api.Job
	var errs []error
	for _, p := range paths {
		up, err := api.Prepare(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		r, err := c.SubmitArchive(ctx, up, password, spec, api.UploadOptions{Progress: a.uploadProgress(report.Safe(up.Filename))})
		errs = append(errs, err)
		if err != nil {
			continue
		}
		results = append(results, result{Archive: p, ArchiveResult: r})
		for _, j := range r.Jobs {
			ids = append(ids, j.ID)
			jobs = append(jobs, api.Job{ID: j.ID, Filename: j.Filename, SampleSHA: j.SHA256, State: "queued", Kind: "file", Profile: spec.Profile})
		}
		for _, d := range r.Dropped {
			a.progress("%s: skipped %s: %s", report.Safe(up.Filename), report.Safe(d.Name), report.Safe(d.Reason))
		}
	}
	serr := a.summarize(paths, errs)
	if w.wait || w.follow {
		if len(ids) == 0 {
			return serr
		}
		if err := a.finish(ctx, c, w, ids, jobs, rank); err != nil {
			return err
		}
		return serr
	}
	if a.outFormat() == "table" {
		a.jobsTable(jobs)
		for _, r := range results {
			for _, d := range r.Dropped {
				fmt.Fprintf(a.env.Stdout, "skipped %s: %s\n", report.Safe(d.Name), report.Safe(d.Reason))
			}
		}
		return serr
	}
	if err := emitList(a, results); err != nil {
		return err
	}
	return serr
}

func (a *app) submitURLCmd() *cobra.Command {
	var sf specFlags
	var w afterSubmit
	cmd := &cobra.Command{
		Use:   "url URL...",
		Short: "Submit URLs for analysis (POST /v1/jobs, kind=url)",
		Long: `Queues a job that opens each URL in the guest's browser. The server only
accepts http(s) URLs to public hosts. Needs an API key.`,
		Example: `  malbox submit url https://example.com/login --wait`,
		Args:    minArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rank, err := failOnRank(w.failOn)
			if err != nil {
				return err
			}
			spec, err := sf.spec(cmd)
			if err != nil {
				return err
			}
			urls, err := a.readArgs(args)
			if err != nil {
				return err
			}
			for _, u := range urls {
				if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
					return usageErr("%q is not an http(s) URL", u)
				}
			}
			c, err := a.keyed("submitting")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			jobs := make([]*api.Job, len(urls))
			errs := forEach(ctx, len(urls), 3, func(ctx context.Context, i int) error {
				j, err := c.SubmitURL(ctx, urls[i], spec)
				jobs[i] = j
				return err
			})
			submitted := collect(jobs, errs)
			var ids []string
			for _, j := range submitted {
				ids = append(ids, j.ID)
			}
			serr := a.summarize(urls, errs)
			if len(ids) == 0 {
				return serr
			}
			if err := a.finish(ctx, c, &w, ids, submitted, rank); err != nil {
				return err
			}
			return serr
		},
	}
	sf.add(cmd, true)
	w.add(cmd)
	return cmd
}

// ---- job actions -------------------------------------------------------

func (a *app) rerunCmd() *cobra.Command {
	var sf specFlags
	var w afterSubmit
	cmd := &cobra.Command{
		Use:   "rerun ID",
		Short: "Run a job's sample again (POST /v1/jobs/finalize with the stored sample)",
		Long: `Queues a new job for the sample of an earlier file job, with that job's
profile, network, timeout, command and labels unless flags override them.
The new job is linked to the old one as its child, as the web UI's Rerun
button does. Needs an API key.`,
		Example: `  malbox rerun 0dedfe7387dbde65-5af320e2a31f4346 -n internet --follow`,
		Args:    exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rank, err := failOnRank(w.failOn)
			if err != nil {
				return err
			}
			spec, err := sf.spec(cmd)
			if err != nil {
				return err
			}
			c, err := a.keyed("rerunning")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			old, err := c.Job(ctx, args[0])
			if err != nil {
				return err
			}
			if old.Kind != "file" || old.SampleSHA == "" {
				return fmt.Errorf("job %s has no stored sample to rerun (kind %s)", old.ID, old.Kind)
			}
			spec = inherit(cmd, spec, old)
			if !cmd.Flags().Changed("parent") {
				spec.ParentJobID = old.ID
			}
			if !cmd.Flags().Changed("command") {
				spec.Command = old.Command
			}
			if !cmd.Flags().Changed("auto-children") {
				spec.AutoAnalyzeChildren = old.AutoAnalyzeChildren
			}
			spec.AllowInput = old.AllowInput
			name := old.Filename
			if name == "" {
				name = "sample"
			}
			j, err := c.Rerun(ctx, old.SampleSHA, name, spec)
			if err != nil {
				return err
			}
			a.progress("job %s  %s", j.ID, c.WebURL(j.ID))
			return a.finish(ctx, c, &w, []string{j.ID}, []api.Job{*j}, rank)
		},
	}
	sf.add(cmd, false)
	w.add(cmd)
	return cmd
}

// inherit fills spec fields the user didn't set from an earlier job.
func inherit(cmd *cobra.Command, spec api.Spec, old *api.Job) api.Spec {
	ch := cmd.Flags().Changed
	if !ch("profile") {
		spec.Profile = old.Profile
	}
	if !ch("network") {
		spec.Network = old.Network
	}
	if !ch("timeout") {
		spec.TimeoutSecs = old.TimeoutSecs
	}
	if !ch("label") {
		spec.Labels = old.Labels
	}
	return spec
}

func (a *app) analyzeChildCmd() *cobra.Command {
	var sf specFlags
	var w afterSubmit
	cmd := &cobra.Command{
		Use:   "analyze-child ID SHA256",
		Short: "Submit a file a job dropped as that job's child",
		Long: `Fetches a dropped file (an artifact of kind dropped-file) and submits it as
a child of the job (parent_job_id), with the parent's profile, network,
timeout and labels unless flags override them: what the web UI's "analyze
as a child run" does. The bytes pass through this machine in a private
temporary file, never executable, deleted afterwards. Needs an API key.`,
		Example: `  malbox analyze-child 0dedfe7387dbde65-5af320e2a31f4346 27f20ef75b46816edda1adaab21792676c15e47f2189545aaa866dc20a2112cc --wait`,
		Args:    exactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			rank, err := failOnRank(w.failOn)
			if err != nil {
				return err
			}
			spec, err := sf.spec(cmd)
			if err != nil {
				return err
			}
			c, err := a.keyed("submitting a child")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			id, sha := args[0], strings.ToLower(args[1])
			parent, err := c.Job(ctx, id)
			if err != nil {
				return err
			}
			arts, err := c.Artifacts(ctx, id)
			if err != nil {
				return err
			}
			art := findSHA(arts, sha)
			if art == nil {
				return fmt.Errorf("job %s has no artifact %s", id, sha)
			}
			if art.Kind != "dropped-file" {
				return fmt.Errorf("artifact %s is a %s; only files the sample dropped run as a child", short(sha), art.Kind)
			}
			name := a.artifactName(ctx, c, id, sha)
			if name == "" {
				name = sha + ".bin"
			}
			spec = inherit(cmd, spec, parent)
			if !cmd.Flags().Changed("parent") {
				spec.ParentJobID = parent.ID
			}
			tmp, err := a.fetchToTemp(ctx, c, id, sha)
			if err != nil {
				return err
			}
			defer os.Remove(tmp)
			up := &api.Upload{Path: tmp, Filename: name, SHA256: sha, Size: art.Size}
			if st, err := os.Stat(tmp); err == nil {
				up.Size = st.Size()
			}
			j, err := c.SubmitFile(ctx, up, spec, api.UploadOptions{Progress: a.uploadProgress(report.Safe(name))})
			if err != nil {
				return err
			}
			a.progress("child job %s  %s", j.ID, c.WebURL(j.ID))
			return a.finish(ctx, c, &w, []string{j.ID}, []api.Job{*j}, rank)
		},
	}
	sf.add(cmd, false)
	w.add(cmd)
	return cmd
}

func findSHA(arts []api.Artifact, sha string) *api.Artifact {
	for i := range arts {
		if strings.EqualFold(arts[i].SHA256, sha) {
			return &arts[i]
		}
	}
	return nil
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// artifactName is the name the run recorded for an artifact (file.drop or
// artifact_ready events), "" when none.
func (a *app) artifactName(ctx context.Context, c *api.Client, id, sha string) string {
	rows, _, err := c.AllEvents(ctx, id)
	if err != nil {
		return ""
	}
	name := ""
	for _, r := range rows {
		e := api.Normalize(r)
		if (e.Kind == "file.drop" || e.Kind == "artifact") && strings.EqualFold(e.Str("sha256"), sha) {
			if n := report.BaseName(e.Str("name")); n != "" {
				name = n
				if e.Kind == "file.drop" {
					break
				}
			}
		}
	}
	return name
}

// fetchToTemp downloads an artifact into a private temp file and checks
// its SHA-256.
func (a *app) fetchToTemp(ctx context.Context, c *api.Client, id, sha string) (string, error) {
	body, _, err := c.OpenArtifact(ctx, id, sha)
	if err != nil {
		return "", err
	}
	defer body.Close()
	f, err := os.CreateTemp("", "malbox-*.bin")
	if err != nil {
		return "", err
	}
	_ = f.Chmod(0o600)
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != strings.ToLower(sha) {
		err = fmt.Errorf("artifact %s: downloaded bytes don't match the SHA-256", short(sha))
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return filepath.Clean(f.Name()), nil
}
