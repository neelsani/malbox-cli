// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
	"git.neels.dev/neelsani/malbox-cli/internal/report"
	"git.neels.dev/neelsani/malbox-cli/internal/zipcrypto"
)

func (a *app) reportCmd() *cobra.Command {
	var failOn string
	var noIntel, all bool
	cmd := &cobra.Command{
		Use:   "report ID",
		Short: "A job's report: verdict, behaviour, YARA, network, files, processes, intel",
		Long: `Summarises a job from its record, event feed, artifacts, behavior-report.json,
config-report.json and third-party intel (GET /v1/samples/{sha}/intel;
--no-intel skips it). YARA rules that also match clean binaries are marked
low confidence and aren't scored, as in the web UI. Windows background
traffic and out-of-scope processes are hidden unless --all.

--json prints the raw server documents: {job, artifacts, behavior_report,
config_report, intel}.`,
		Example: `  malbox report 0dedfe7387dbde65-5af320e2a31f4346
  malbox report ID --json | jq .behavior_report.tags
  malbox report ID --fail-on suspicious`,
		Args: exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rank, err := failOnRank(failOn)
			if err != nil {
				return err
			}
			if err := a.noCSV("report"); err != nil {
				return err
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			id := args[0]
			var rawJob json.RawMessage
			if err := c.JSON(ctx, api.Request{Method: "GET", Path: "/v1/jobs/" + url.PathEscape(id), Idempotent: true}, &rawJob); err != nil {
				return err
			}
			var job api.Job
			if err := json.Unmarshal(rawJob, &job); err != nil {
				return err
			}
			in := report.Input{Job: &job, WebURL: c.WebURL(job.ID), All: all}
			arts, err := c.Artifacts(ctx, id)
			if err != nil {
				return err
			}
			in.Artifacts = arts
			bundle := map[string]any{"job": rawJob, "artifacts": arts}
			br, rawBR, err := c.BehaviorReport(ctx, id, arts)
			switch {
			case err == nil:
				in.Behavior = br
				bundle["behavior_report"] = rawBR
			case errors.Is(err, api.ErrNoReport):
				if job.Terminal() {
					in.Notes = append(in.Notes, "the job has no behavior report")
				}
			default:
				in.Notes = append(in.Notes, "behavior report unavailable: "+a.redact(err.Error()))
			}
			if cr := api.FindArtifact(arts, "config-report"); cr != nil {
				var raw json.RawMessage
				if err := c.ArtifactJSON(ctx, id, cr.SHA256, &raw); err == nil {
					var cfg api.ConfigReport
					if json.Unmarshal(raw, &cfg) == nil {
						in.Config = &cfg
					}
					bundle["config_report"] = raw
				} else {
					in.Notes = append(in.Notes, "config report unavailable: "+a.redact(err.Error()))
				}
			}
			if !noIntel && job.SampleSHA != "" {
				if intel, err := c.Intel(ctx, job.SampleSHA); err == nil {
					in.Intel = intel
					bundle["intel"] = intel
				} else if !api.IsStatus(err, 404) {
					in.Notes = append(in.Notes, "intel unavailable: "+a.redact(err.Error()))
				}
			}
			if a.outFormat() != "table" {
				if err := a.emitOne(bundle); err != nil {
					return err
				}
				return verdictExit(rank, []api.Job{job})
			}
			rows, _, err := c.AllEvents(ctx, id)
			if err != nil {
				in.Notes = append(in.Notes, "events unavailable: "+a.redact(err.Error()))
			}
			for _, r := range rows {
				in.Events = append(in.Events, api.Normalize(r))
			}
			report.Render(a.env.Stdout, in, a.style())
			return verdictExit(rank, []api.Job{job})
		},
	}
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit 3 if the verdict is at least malicious|suspicious")
	cmd.Flags().BoolVar(&noIntel, "no-intel", false, "skip the third-party intel lookup")
	cmd.Flags().BoolVar(&all, "all", false, "include background activity and all tag evidence")
	return cmd
}

func (a *app) iocsCmd() *cobra.Command {
	var kinds string
	var noStatic bool
	cmd := &cobra.Command{
		Use:   "iocs ID",
		Short: "A job's indicators (from behavior-report.json)",
		Long: `Lists the indicators of compromise in the job's behavior report: network
(domain, ipv4, ipv6, url, …) then host (registry_key, mutex, file_path,
hashes, …). --format csv writes kind,value,hits,sources with formula-safe
cells. STIX isn't offered: the server doesn't produce it.`,
		Example: `  malbox iocs ID
  malbox iocs ID --kind domain,ipv4,url --format csv > iocs.csv
  malbox iocs ID --json | jq -r '.[] | select(.kind=="domain") | .value'`,
		Args: exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.cl()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			arts, err := c.Artifacts(ctx, args[0])
			if err != nil {
				return err
			}
			br, _, err := c.BehaviorReport(ctx, args[0], arts)
			if errors.Is(err, api.ErrNoReport) {
				return fmt.Errorf("job %s has no behavior report yet (it is written when the run ends)", args[0])
			}
			if err != nil {
				return err
			}
			list := report.IOCs(br, splitList(kinds))
			if noStatic {
				kept := list[:0]
				for _, i := range list {
					if !report.Static(i) {
						kept = append(kept, i)
					}
				}
				list = kept
			}
			switch a.outFormat() {
			case "csv":
				return report.WriteIOCsCSV(a.env.Stdout, list)
			case "table":
				tw := a.table()
				fmt.Fprintln(tw, "KIND\tVALUE\tHITS\tSEEN IN")
				for _, i := range list {
					fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", i.Kind, report.Trunc(report.Safe(i.Value), 100), i.Hits, report.Safe(strings.Join(i.Sources, " ")))
				}
				return tw.Flush()
			}
			return emitList(a, list)
		},
	}
	cmd.Flags().StringVar(&kinds, "kind", "", "only these kinds, comma separated (domain, ipv4, url, mutex, …)")
	cmd.Flags().BoolVar(&noStatic, "no-static", false, "leave out indicators only found as strings in the file")
	return cmd
}

func (a *app) artifactsCmd() *cobra.Command {
	var kinds string
	cmd := &cobra.Command{
		Use:     "artifacts ID",
		Short:   "List a job's artifacts (GET /v1/jobs/{id}/artifacts)",
		Example: `  malbox artifacts ID --kind dropped-file,pcap`,
		Args:    exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.noCSV("artifacts"); err != nil {
				return err
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			arts, err := c.Artifacts(ctx, args[0])
			if err != nil {
				return err
			}
			filters := splitList(kinds)
			var out []api.Artifact
			for _, x := range arts {
				if api.MatchKind(x.Kind, x.Kind, filters) {
					out = append(out, x)
				}
			}
			if a.outFormat() != "table" {
				return emitList(a, out)
			}
			names := a.artifactNames(ctx, c, args[0])
			tw := a.table()
			fmt.Fprintln(tw, "KIND\tSHA256\tSIZE\tNAME")
			for _, x := range out {
				n := names[strings.ToLower(x.SHA256)]
				if api.LiveMalware(x.Kind) {
					n += "  (live malware)"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", x.Kind, x.SHA256, report.Bytes(x.Size), report.Safe(strings.TrimSpace(n)))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&kinds, "kind", "", "only these kinds (sample, dropped-file, pcap, screenshot, behavior-report, …)")
	return cmd
}

// artifactNames maps sha256 to the names the run's events give it.
func (a *app) artifactNames(ctx context.Context, c *api.Client, id string) map[string]string {
	out := map[string]string{}
	rows, _, err := c.AllEvents(ctx, id)
	if err != nil {
		return out
	}
	for _, r := range rows {
		e := api.Normalize(r)
		h := strings.ToLower(e.Str("sha256"))
		if h == "" {
			continue
		}
		switch e.Kind {
		case "file.drop":
			out[h] = firstNonEmpty(e.Str("path"), e.Str("name"))
		case "artifact":
			if _, ok := out[h]; !ok {
				out[h] = e.Str("name")
			}
		}
	}
	return out
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func (a *app) downloadCmd() *cobra.Command {
	var out string
	var yes, zipIt, force bool
	var password string
	cmd := &cobra.Command{
		Use:   "download ID SHA256",
		Short: "Download an artifact (GET /v1/jobs/{id}/artifacts/{sha})",
		Long: `Downloads one artifact of a job. The server answers with a redirect to a
presigned storage URL, fetched without your API key; the bytes are
checked against the SHA-256.

The sample, dropped files, files fetched from the guest and memory/process
dumps are LIVE MALWARE. Like the web UI, malbox asks before downloading
them (or takes --yes), and saves them as <sha256>.bin, never under their
own name. Files are written without execute permission (0600 for malware).
Nothing is ever run.

--zip wraps the file in a ZIP encrypted with the password "infected" (the
usual convention for malware archives; ZipCrypto, which keeps antivirus
from quarantining it, not secret). The server has no zip download: the
archive is made locally. Other artifacts (reports, pcaps, screenshots)
keep their name.`,
		Example: `  malbox download ID 27f20ef75b46816edda1adaab21792676c15e47f2189545aaa866dc20a2112cc --zip --yes
  malbox download ID <behavior-report sha> -o report.json`,
		Args: exactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, sha := args[0], strings.ToLower(args[1])
			if !isSHA256(sha) {
				return usageErr("%q is not a SHA-256", args[1])
			}
			c, err := a.cl()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			arts, err := c.Artifacts(ctx, id)
			if err != nil {
				return err
			}
			art := findSHA(arts, sha)
			if art == nil {
				return fmt.Errorf("job %s has no artifact %s", id, sha)
			}
			live := api.LiveMalware(art.Kind)
			if live {
				a.errf("WARNING: %s is live malware (%s, %s). Handle it only on an isolated analysis machine; never run it.", short(sha), art.Kind, report.Bytes(art.Size))
				if !yes {
					if err := a.confirm(); err != nil {
						return err
					}
				}
			}
			name := sha + ".bin"
			if art.Kind == "memory-dump" && a.zstdArtifact(ctx, c, id, sha) {
				// The node stores full memory dumps zstd-compressed.
				name += ".zst"
			}
			inZip := name
			if !live {
				name = defaultArtifactName(art)
			}
			if zipIt {
				name = sha + ".zip"
				if password == "" {
					password = zipcrypto.DefaultPassword
				}
			}
			if out == "-" {
				if zipIt {
					return usageErr("--zip writes a file; give -o a path")
				}
				tmp, err := a.fetchToTemp(ctx, c, id, sha)
				if err != nil {
					return err
				}
				defer os.Remove(tmp)
				f, err := os.Open(tmp)
				if err != nil {
					return err
				}
				defer f.Close()
				_, err = io.Copy(a.env.Stdout, f)
				return err
			}
			dest := name
			if out != "" {
				if st, err := os.Stat(out); err == nil && st.IsDir() {
					dest = filepath.Join(out, name)
				} else {
					dest = out
				}
			}
			if _, err := os.Lstat(dest); err == nil && !force {
				return fmt.Errorf("%s exists; --force overwrites it", dest)
			}
			tmp, err := a.fetchToTemp(ctx, c, id, sha)
			if err != nil {
				return err
			}
			defer os.Remove(tmp)
			mode := os.FileMode(0o644)
			if live {
				mode = 0o600
			}
			if zipIt {
				err = writeZip(tmp, dest, inZip, password, mode)
			} else {
				err = moveFile(tmp, dest, mode)
			}
			if err != nil {
				return err
			}
			if a.outFormat() == "table" {
				msg := fmt.Sprintf("saved %s (%s, %s)", dest, art.Kind, report.Bytes(art.Size))
				if zipIt {
					msg += fmt.Sprintf(", zip password %q", password)
				}
				fmt.Fprintln(a.env.Stdout, msg)
				return nil
			}
			return a.emitOne(map[string]any{"path": dest, "sha256": sha, "kind": art.Kind, "size": art.Size, "zip": zipIt, "live_malware": live})
		},
	}
	f := cmd.Flags()
	f.StringVarP(&out, "output", "o", "", "file or directory to write (- for stdout)")
	f.BoolVarP(&yes, "yes", "y", false, "don't ask before downloading live malware")
	f.BoolVar(&zipIt, "zip", false, `wrap it in a ZIP encrypted with "infected"`)
	f.StringVar(&password, "zip-password", "", `the zip's password (default "infected")`)
	f.BoolVar(&force, "force", false, "overwrite an existing file")
	return cmd
}

// zstdArtifact reports whether an artifact's bytes are a zstd stream,
// from its first four: memory dumps are stored compressed since
// December 2026, as memory.raw.zst, and raw before.
func (a *app) zstdArtifact(ctx context.Context, c *api.Client, id, sha string) bool {
	body, _, err := c.OpenArtifact(ctx, id, sha)
	if err != nil {
		return false
	}
	defer body.Close()
	head := make([]byte, 4)
	if _, err := io.ReadFull(body, head); err != nil {
		return false
	}
	return bytes.Equal(head, []byte{0x28, 0xb5, 0x2f, 0xfd})
}

func defaultArtifactName(a *api.Artifact) string {
	ext := map[string]string{
		"behavior-report": ".json", "static-report": ".json", "config-report": ".json", "memdump-report": ".json",
		"pcap": ".pcap", "screenshot": ".png", "replay": ".mp4", "video": ".mp4",
	}[a.Kind]
	if ext == "" {
		ext = ".bin"
	}
	return a.Kind + "-" + a.SHA256[:12] + ext
}

// confirm asks on the terminal; without one it refuses.
func (a *app) confirm() error {
	if !a.env.StdinTTY || !a.env.StderrTTY {
		return &exitError{code: ExitUsage, err: errors.New("refusing to download live malware without --yes (no terminal to ask on)")}
	}
	fmt.Fprint(a.env.Stderr, "Type 'yes' to download it: ")
	line, _ := bufio.NewReader(a.env.Stdin).ReadString('\n')
	if strings.TrimSpace(strings.ToLower(line)) != "yes" {
		return &exitError{code: ExitError, err: errors.New("download cancelled")}
	}
	return nil
}

func isSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func moveFile(src, dest string, mode os.FileMode) error {
	if err := os.Chmod(src, mode); err != nil {
		return err
	}
	if err := os.Rename(src, dest); err == nil {
		return nil
	}
	// across filesystems: copy
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dest, mode)
}

func writeZip(src, dest, entry, password string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if err := zipcrypto.WriteFile(out, entry, in, password, time.Now()); err != nil {
		out.Close()
		os.Remove(dest)
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dest, mode)
}
