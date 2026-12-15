// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.neels.dev/neelsani/malbox-cli/internal/cli"
	"git.neels.dev/neelsani/malbox-cli/internal/fake"
	"git.neels.dev/neelsani/malbox-cli/internal/zipcrypto"
)

type opts struct {
	key   string
	tty   bool
	stdin string
	env   map[string]string
	// sleeps records the app's waits.
	sleeps *[]time.Duration
	// opened records the URLs the browser opener got.
	opened *[]string
	// browser, when set, also gets each URL the opener got, and its
	// error is the opener's.
	browser func(u string) error
	// listen replaces login's listener for the browser's callback.
	listen func(network, addr string) (net.Listener, error)
	// loopbackTimeout is login's wait for the browser (default 5s).
	loopbackTimeout time.Duration
}

type result struct {
	code           int
	stdout, stderr string
}

func run(t *testing.T, f *fake.Server, o opts, args ...string) result {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config.json")
	env := map[string]string{"MALBOX_API": f.API.URL, "MALBOX_CONFIG": cfg}
	if o.key != "" {
		env["MALBOX_API_KEY"] = o.key
	}
	for k, v := range o.env {
		env[k] = v
	}
	var out, errb bytes.Buffer
	sleep := func(ctx context.Context, d time.Duration) error {
		if o.sleeps != nil {
			*o.sleeps = append(*o.sleeps, d)
		}
		return ctx.Err()
	}
	open := func(u string) error {
		if o.opened == nil {
			t.Errorf("the browser opener ran for %s", u)
			return nil
		}
		*o.opened = append(*o.opened, u)
		if o.browser != nil {
			return o.browser(u)
		}
		return nil
	}
	if o.loopbackTimeout == 0 {
		o.loopbackTimeout = 5 * time.Second
	}
	code := cli.Run(context.Background(), args, cli.Env{
		Stdin:       strings.NewReader(o.stdin),
		Stdout:      &out,
		Stderr:      &errb,
		Getenv:      func(k string) string { return env[k] },
		StdinTTY:    o.tty,
		StdoutTTY:   o.tty,
		StderrTTY:   o.tty,
		Sleep:       sleep,
		OpenBrowser: open,
		Listen:      o.listen,

		LoopbackTimeout: o.loopbackTimeout,
	})
	return result{code, out.String(), errb.String()}
}

func writeSample(t *testing.T, name string, n int) (string, string) {
	t.Helper()
	b := make([]byte, n)
	_, _ = rand.Read(b)
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return p, hex.EncodeToString(sum[:])
}

// noLeak checks the key appears nowhere but the API's Authorization header.
func noLeak(t *testing.T, f *fake.Server, outputs ...string) {
	t.Helper()
	secret := fake.Key[len("mbx_0123456789ab_"):]
	for _, o := range outputs {
		if strings.Contains(o, secret) {
			t.Fatalf("output leaked the key:\n%s", o)
		}
	}
	for _, r := range f.All() {
		if r.Server == "s3" {
			for k, vs := range r.Header {
				for _, v := range vs {
					if strings.Contains(v, secret) {
						t.Fatalf("storage request %s %s carried the key in %s", r.Method, r.Path, k)
					}
				}
			}
		}
		if strings.Contains(r.Query, secret) || strings.Contains(string(r.Body), secret) {
			t.Fatalf("%s %s carried the key in its query or body", r.Method, r.Path)
		}
	}
}

func TestSubmitPresignedFlow(t *testing.T) {
	f := fake.New()
	defer f.Close()
	path, sha := writeSample(t, "invoice.exe", 4096)
	r := run(t, f, opts{key: fake.Key}, "submit", path, "-p", "windows-10-22h2", "-n", "internet", "-t", "2m", "-l", "a", "-l", "b", "--show-submitter", "--json", "-v")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	var job map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &job); err != nil {
		t.Fatalf("stdout isn't a JSON job: %v\n%s", err, r.stdout)
	}
	if job["sample_sha"] != sha || job["filename"] != "invoice.exe" {
		t.Fatalf("job %v", job)
	}

	// presign, carrying the key
	pre := f.Seen("api", "POST", "/v1/jobs/presign")
	if len(pre) != 1 || pre[0].Header.Get("Authorization") != "Bearer "+fake.Key {
		t.Fatalf("presign: %+v", pre)
	}
	var preBody map[string]any
	_ = json.Unmarshal(pre[0].Body, &preBody)
	if preBody["sha256"] != sha || preBody["filename"] != "invoice.exe" || preBody["size"] != float64(4096) {
		t.Fatalf("presign body %v", preBody)
	}
	// the PUT: signed checksum header, exact length, no key
	puts := f.Seen("s3", "PUT", "/malbox/samples/"+sha)
	if len(puts) != 1 {
		t.Fatalf("%d PUTs", len(puts))
	}
	put := puts[0]
	raw, _ := hex.DecodeString(sha)
	if put.Header.Get("X-Amz-Checksum-Sha256") == "" || put.Header.Get("Authorization") != "" || put.Header.Get("Content-Type") != "application/octet-stream" || len(put.Body) != 4096 {
		t.Fatalf("PUT headers %v", put.Header)
	}
	_ = raw
	// finalize with the upload ticket and the spec
	fin := f.Seen("api", "POST", "/v1/jobs/finalize")
	if len(fin) != 1 || fin[0].Header.Get("X-Upload-Ticket") != "tkt-"+sha {
		t.Fatalf("finalize: %+v", fin)
	}
	var finBody struct {
		Spec map[string]any `json:"spec"`
	}
	_ = json.Unmarshal(fin[0].Body, &finBody)
	if finBody.Spec["profile"] != "windows-10-22h2" || finBody.Spec["network"] != "internet" || finBody.Spec["timeout_secs"] != float64(120) || finBody.Spec["show_submitter"] != true || finBody.Spec["kind"] != "file" {
		t.Fatalf("spec %v", finBody.Spec)
	}
	if !strings.Contains(r.stderr, "-> PUT") || !strings.Contains(r.stderr, "<presigned>") {
		t.Fatalf("verbose log missing the PUT or showed its signature:\n%s", r.stderr)
	}
	noLeak(t, f, r.stdout, r.stderr)
}

func TestSubmit409SampleExists(t *testing.T) {
	f := fake.New()
	defer f.Close()
	path, sha := writeSample(t, "x.exe", 100)
	f.StoreSample(mustRead(t, path))
	f.HideFromHead[sha] = true // landed between the existence check and presign
	r := run(t, f, opts{key: fake.Key}, "submit", path, "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if n := len(f.Seen("s3", "PUT", "")); n != 0 {
		t.Fatalf("%d PUTs after 409 sample_exists", n)
	}
	if n := len(f.Seen("api", "POST", "/v1/jobs/finalize")); n != 1 {
		t.Fatalf("%d finalizes", n)
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSubmitAlreadyStoredSkipsUpload(t *testing.T) {
	f := fake.New()
	defer f.Close()
	path, _ := writeSample(t, "x.exe", 100)
	f.StoreSample(mustRead(t, path))
	r := run(t, f, opts{key: fake.Key}, "submit", path)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if len(f.Seen("api", "POST", "/v1/jobs/presign")) != 0 || len(f.Seen("s3", "PUT", "")) != 0 {
		t.Fatal("uploaded a stored sample")
	}
}

func TestSubmitWithoutKey(t *testing.T) {
	f := fake.New()
	defer f.Close()
	path, _ := writeSample(t, "x.exe", 10)
	r := run(t, f, opts{}, "submit", path)
	if r.code != cli.ExitError {
		t.Fatalf("exit %d", r.code)
	}
	if !strings.Contains(r.stderr, "Turnstile") || !strings.Contains(r.stderr, "malbox login") {
		t.Fatalf("unhelpful error: %s", r.stderr)
	}
	if len(f.All()) != 0 {
		t.Fatal("requests sent without a key")
	}
}

func TestRateLimitRetry(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.Fail429 = 3
	path, _ := writeSample(t, "x.exe", 10)
	r := run(t, f, opts{key: fake.Key}, "submit", path, "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
}

func TestDailyCap(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.CapReached = true
	a, _ := writeSample(t, "a.exe", 10)
	b, _ := writeSample(t, "b.exe", 11)
	r := run(t, f, opts{key: fake.Key}, "submit", a, b, "--concurrency", "1")
	if r.code != cli.ExitCap {
		t.Fatalf("exit %d, want %d: %s", r.code, cli.ExitCap, r.stderr)
	}
	if !strings.Contains(r.stderr, "daily submission cap") {
		t.Fatalf("stderr: %s", r.stderr)
	}
	if n := len(f.Seen("api", "POST", "/v1/jobs/finalize")); n != 1 {
		t.Fatalf("%d finalizes: the cap should stop the batch", n)
	}
	noLeak(t, f, r.stdout, r.stderr)
}

func TestBadKeyNotLeaked(t *testing.T) {
	f := fake.New()
	defer f.Close()
	bad := "mbx_ffffffffffff_bm90LXRoZS1rZXktYXQtYWxsLW5vdC10aGUta2V5LWF0LWFs"
	f.AddJob(map[string]any{"id": "j1", "state": "completed", "kind": "file"})
	r := run(t, f, opts{key: bad}, "job", "j1", "-v")
	if r.code != cli.ExitError || !strings.Contains(r.stderr, "invalid or revoked") {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if strings.Contains(r.stderr+r.stdout, "bm90LXRoZS1rZXkt") {
		t.Fatalf("key leaked: %s", r.stderr)
	}
}

func TestWhoamiShowsPrefixOnly(t *testing.T) {
	f := fake.New()
	defer f.Close()
	r := run(t, f, opts{key: fake.Key, tty: true}, "whoami")
	if r.code != 0 || !strings.Contains(r.stdout, "analyst") || !strings.Contains(r.stdout, "mbx_0123456789ab…") {
		t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r2 := run(t, f, opts{key: fake.Key}, "whoami")
	r3 := run(t, f, opts{key: fake.Key}, "config")
	noLeak(t, f, r.stdout, r2.stdout, r3.stdout)
}

func TestInitStoresKeyPrivately(t *testing.T) {
	f := fake.New()
	defer f.Close()
	cfg := filepath.Join(t.TempDir(), "sub", "config.json")
	r := run(t, f, opts{stdin: fake.Key + "\n", env: map[string]string{"MALBOX_CONFIG": cfg}}, "init", "--key-stdin")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	st, err := os.Stat(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v", st.Mode().Perm())
	}
	if !strings.Contains(string(mustRead(t, cfg)), fake.Key) {
		t.Fatal("key not stored")
	}
	noLeak(t, f, r.stdout, r.stderr)
	// the stored key is used
	r = run(t, f, opts{env: map[string]string{"MALBOX_CONFIG": cfg}}, "whoami", "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"login": "analyst"`) {
		t.Fatalf("whoami with the stored key: %d %s %s", r.code, r.stdout, r.stderr)
	}
	// a malformed key is refused before any request
	r = run(t, f, opts{stdin: "hunter2\n"}, "init", "--key-stdin")
	if r.code != cli.ExitUsage {
		t.Fatalf("exit %d", r.code)
	}
}

func completedJob(f *fake.Server, id, label string, score int) {
	f.AddJob(map[string]any{"id": id, "state": "completed", "kind": "file", "filename": id + ".exe", "profile": "windows-11-23h2",
		"network": "simulated", "submitted_at": "2026-12-13T10:00:00Z", "sample_sha": strings.Repeat("ab", 32),
		"verdict": map[string]any{"label": label, "score": score}})
}

func TestJSONvsTable(t *testing.T) {
	f := fake.New()
	defer f.Close()
	completedJob(f, "j1", "malicious", 90)
	r := run(t, f, opts{tty: true}, "job", "j1")
	if r.code != 0 || !strings.HasPrefix(r.stdout, "ID ") || !strings.Contains(r.stdout, "malicious") {
		t.Fatalf("table:\n%s", r.stdout)
	}
	r = run(t, f, opts{}, "job", "j1") // piped: JSON
	var j map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &j); err != nil || j["id"] != "j1" {
		t.Fatalf("piped output isn't JSON: %s", r.stdout)
	}
	r = run(t, f, opts{tty: true}, "job", "j1", "--json")
	if json.Unmarshal([]byte(r.stdout), &j) != nil {
		t.Fatalf("--json on a tty: %s", r.stdout)
	}
	r = run(t, f, opts{}, "job", "j1", "--format", "table")
	if !strings.HasPrefix(r.stdout, "ID ") || strings.Contains(r.stdout, "\x1b[") {
		t.Fatalf("--format table when piped (no colour): %q", r.stdout)
	}
	r = run(t, f, opts{}, "job", "j1", "--format", "yaml")
	if r.code != cli.ExitUsage {
		t.Fatalf("bad --format: exit %d", r.code)
	}
}

func TestFailOn(t *testing.T) {
	f := fake.New()
	defer f.Close()
	completedJob(f, "mal", "malicious", 100)
	completedJob(f, "sus", "suspicious", 40)
	completedJob(f, "fam", "Lumma", 75) // a family label is malicious
	completedJob(f, "ben", "benign", 0)
	cases := []struct {
		id, failOn string
		want       int
	}{
		{"mal", "malicious", cli.ExitVerdict},
		{"fam", "malicious", cli.ExitVerdict},
		{"sus", "malicious", cli.ExitOK},
		{"sus", "suspicious", cli.ExitVerdict},
		{"ben", "suspicious", cli.ExitOK},
		{"mal", "", cli.ExitOK},
		{"mal", "bogus", cli.ExitUsage},
	}
	for _, c := range cases {
		args := []string{"wait", c.id}
		if c.failOn != "" {
			args = append(args, "--fail-on", c.failOn)
		}
		if r := run(t, f, opts{}, args...); r.code != c.want {
			t.Errorf("wait %s --fail-on %q: exit %d, want %d (%s)", c.id, c.failOn, r.code, c.want, r.stderr)
		}
	}
}

func TestSubmitWaitFailOn(t *testing.T) {
	f := fake.New()
	defer f.Close()
	path, _ := writeSample(t, "x.exe", 50)
	f.OnNewJob = func(j *fake.Job) {
		j.CompleteAfter = 2
		j.FinalVerdict = map[string]any{"label": "malicious", "score": 100}
	}
	r := run(t, f, opts{key: fake.Key}, "submit", path, "--wait", "--fail-on", "malicious", "--json")
	if r.code != cli.ExitVerdict {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	var j map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &j); err != nil || j["state"] != "completed" {
		t.Fatalf("waited job: %s", r.stdout)
	}
}

func TestWaitFailedJob(t *testing.T) {
	f := fake.New()
	defer f.Close()
	j := f.AddJob(map[string]any{"id": "j1", "state": "queued", "kind": "file"})
	j.FinalState = "failed"
	if r := run(t, f, opts{}, "wait", "j1"); r.code != cli.ExitJobFailed {
		t.Fatalf("exit %d", r.code)
	}
}

func TestStdinBatch(t *testing.T) {
	f := fake.New()
	defer f.Close()
	completedJob(f, "j1", "benign", 0)
	completedJob(f, "j2", "malicious", 90)
	completedJob(f, "j3", "suspicious", 40)
	r := run(t, f, opts{stdin: "j1\n# comment\n\nj2 j3\n"}, "job", "-", "--format", "jsonl", "--concurrency", "2")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines:\n%s", len(lines), r.stdout)
	}
	for i, want := range []string{"j1", "j2", "j3"} {
		var j map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &j); err != nil || j["id"] != want {
			t.Fatalf("line %d: %s", i, lines[i])
		}
	}
	// one missing id: the rest still print, exit 1
	r = run(t, f, opts{stdin: "j1\nnope\n"}, "job", "-", "--format", "jsonl")
	if r.code != cli.ExitError || strings.Count(r.stdout, "\n") != 1 || !strings.Contains(r.stderr, "nope") {
		t.Fatalf("partial batch: %d %q %q", r.code, r.stdout, r.stderr)
	}
	// hash lookups from stdin
	sha := strings.Repeat("ab", 32)
	r = run(t, f, opts{stdin: sha + "\n" + strings.Repeat("cd", 32) + "\n"}, "hash", "-", "--json")
	var hs []map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &hs); err != nil || len(hs) != 2 {
		t.Fatalf("hash batch: %s %s", r.stdout, r.stderr)
	}
	if jobs := hs[0]["jobs"].([]any); len(jobs) != 3 {
		t.Fatalf("hash %s: %d jobs", sha, len(jobs))
	}
	// submit from stdin
	a, _ := writeSample(t, "a.exe", 10)
	b, _ := writeSample(t, "b.exe", 12)
	r = run(t, f, opts{key: fake.Key, stdin: a + "\n" + b + "\n"}, "submit", "-", "--format", "jsonl")
	if r.code != 0 || strings.Count(r.stdout, "\n") != 2 {
		t.Fatalf("submit -: %d %s %s", r.code, r.stdout, r.stderr)
	}
}

func TestDownloadMalware(t *testing.T) {
	f := fake.New()
	defer f.Close()
	completedJob(f, "j1", "malicious", 90)
	data := []byte("MZ pretend malware")
	sha := f.AddArtifact("j1", "dropped-file", "evil.exe", data)
	dir := t.TempDir()

	// no terminal, no --yes: refused, nothing written
	r := run(t, f, opts{}, "download", "j1", sha, "-o", dir)
	if r.code != cli.ExitUsage || !strings.Contains(r.stderr, "live malware") {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("wrote a file without confirmation")
	}
	// confirmed on a terminal
	r = run(t, f, opts{key: fake.Key, tty: true, stdin: "yes\n"}, "download", "j1", sha, "-o", dir)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	p := filepath.Join(dir, sha+".bin")
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o111 != 0 || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if !bytes.Equal(mustRead(t, p), data) {
		t.Fatal("content differs")
	}
	noLeak(t, f, r.stdout, r.stderr)
	// --zip --yes: an infected-password zip
	r = run(t, f, opts{}, "download", "j1", sha, "-o", dir, "--zip", "--yes")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	got, err := zipcrypto.Decrypt(filepath.Join(dir, sha+".zip"), "infected")
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("zip: %v", err)
	}
	// an existing file isn't overwritten
	r = run(t, f, opts{}, "download", "j1", sha, "-o", dir, "--yes")
	if r.code == 0 {
		t.Fatal("overwrote without --force")
	}
}

// A full memory dump is stored zstd-compressed since the node compresses
// it before upload; it is saved as <sha256>.bin.zst, so whoever opens it
// knows to decompress it. A raw dump from before stays <sha256>.bin.
func TestDownloadCompressedMemoryDump(t *testing.T) {
	f := fake.New()
	defer f.Close()
	completedJob(f, "j1", "benign", 0)
	zst := append([]byte{0x28, 0xb5, 0x2f, 0xfd}, []byte("pretend frame")...)
	zsha := f.AddArtifact("j1", "memory-dump", "memory.raw.zst", zst)
	rsha := f.AddArtifact("j1", "memory-dump", "memory.raw", []byte("ELF pretend core"))
	dir := t.TempDir()
	for sha, name := range map[string]string{zsha: zsha + ".bin.zst", rsha: rsha + ".bin"} {
		r := run(t, f, opts{}, "download", "j1", sha, "-o", dir, "--yes")
		if r.code != 0 {
			t.Fatalf("exit %d: %s", r.code, r.stderr)
		}
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("not saved as %s: %v", name, err)
		}
	}
	if got := mustRead(t, filepath.Join(dir, zsha+".bin.zst")); !bytes.Equal(got, zst) {
		t.Error("compressed dump's content differs")
	}
	// in a zip, the entry carries the extension too
	r := run(t, f, opts{}, "download", "j1", zsha, "-o", filepath.Join(dir, "d.zip"), "--zip", "--yes")
	if r.code != 0 {
		t.Fatalf("zip: exit %d: %s", r.code, r.stderr)
	}
	if raw := mustRead(t, filepath.Join(dir, "d.zip")); !bytes.Contains(raw, []byte(zsha+".bin.zst")) {
		t.Error("zip entry not named .bin.zst")
	}
}

func TestDownloadReportNoPrompt(t *testing.T) {
	f := fake.New()
	defer f.Close()
	completedJob(f, "j1", "benign", 0)
	sha := f.AddArtifact("j1", "behavior-report", "behavior-report.json", []byte(`{"tags":[]}`))
	out := filepath.Join(t.TempDir(), "r.json")
	r := run(t, f, opts{}, "download", "j1", sha, "-o", out)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if st, _ := os.Stat(out); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

func richJob(f *fake.Server) {
	completedJob(f, "j1", "malicious", 100)
	f.AddEvent("j1", "job_state", map[string]any{"state": "running"})
	ev := func(kind string, fields map[string]any) {
		f.AddEvent("j1", "telemetry."+kind, map[string]any{"ts": "2026-12-13T10:00:05Z", "source": "guest", "fields": fields})
	}
	ev("proc.start", map[string]any{"pid": 100, "ppid": 4, "image": `C:\Users\u\evil.exe`, "cmdline": `"C:\Users\u\evil.exe"`, "scope": true})
	ev("proc.start", map[string]any{"pid": 200, "ppid": 100, "image": `C:\Windows\System32\cmd.exe`, "cmdline": "cmd /c whoami", "scope": true})
	ev("proc.start", map[string]any{"pid": 300, "ppid": 200, "image": `C:\Windows\System32\whoami.exe`, "cmdline": "whoami", "scope": true})
	ev("proc.start", map[string]any{"pid": 900, "ppid": 4, "image": `C:\Windows\System32\svchost.exe`, "scope": false})
	ev("net.dns", map[string]any{"qname": "c2.bad.example", "qtype": "A"})
	ev("net.dns", map[string]any{"qname": "www.msftconnecttest.com", "qtype": "A"})
	ev("net.http", map[string]any{"method": "POST", "scheme": "http", "host": "c2.bad.example", "path": "/gate.php"})
	ev("net.conn", map[string]any{"pid": 100, "proto": "tcp", "dst": "203.0.113.5", "dport": 443, "op": "connect"})
	ev("file.write", map[string]any{"pid": 900, "path": `C:\Windows\noise.log`, "bytes": 5})
	f.AddEvent("j1", "yara_hit", map[string]any{"rule": "AgentTesla_v3", "source_sha256": strings.Repeat("ab", 32)})
	f.AddEvent("j1", "yara_hit", map[string]any{"rule": "pe_detect_tls_callbacks", "goodware": true, "source_sha256": strings.Repeat("ab", 32)})
	f.AddEvent("j1", "suricata_alert", map[string]any{"signature": "ET MALWARE gate.php POST", "severity": 1, "src_ip": "10.0.0.10", "src_port": 49000, "dest_ip": "203.0.113.5", "dest_port": 80, "app_proto": "http", "raw": map[string]any{"tls": map[string]any{"sni": "c2.bad.example"}}})
	f.AddEvent("j1", "config_extracted", map[string]any{"family": "AgentTesla", "c2": map[string]any{"smtp": "mail.bad.example"}, "source_sha256": strings.Repeat("ab", 32)})
	f.AddArtifact("j1", "behavior-report", "behavior-report.json", []byte(`{
	  "tags":[{"id":"persistence.autorun-registry","title":"Persists via Run key","severity":4,"mitre_ids":["T1547.001"],"evidence":["HKCU\\Run\\evil"],"hits":1},
	          {"id":"network.dns-lookup","title":"Performs DNS resolution","severity":1,"hits":2}],
	  "verdict":{"label":"malicious","score":100,"max_severity":"high","tag_count":2},
	  "iocs":{"domain":[{"kind":"domain","value":"c2.bad.example","sources":["net.dns"],"hits":2},{"kind":"domain","value":"System.Drawing","sources":["static.strings"],"hits":1}],
	          "mutex":[{"kind":"mutex","value":"=cmd|'/c calc'!A0","sources":["mutex.create"],"hits":1}]}}`))
}

func TestReport(t *testing.T) {
	f := fake.New()
	defer f.Close()
	richJob(f)
	r := run(t, f, opts{tty: true, env: map[string]string{"NO_COLOR": "1"}}, "report", "j1")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{
		"malicious  score 100/100",
		"family: AgentTesla",
		"high     Persists via Run key",
		"[T1547.001]",
		"AgentTesla_v3",
		"pe_detect_tls_callbacks  (low confidence: also matches clean binaries; not scored)",
		"c2 mail.bad.example",
		"c2.bad.example",
		"POST http://c2.bad.example/gate.php",
		"tcp 203.0.113.5:443  by evil.exe",
		"ET MALWARE gate.php POST",
		"evil.exe [100]",
		"└─ cmd.exe [200]",
		"   └─ whoami.exe [300]",
		"virustotal      malicious  score 60  agenttesla",
		"Indicators (3)",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	for _, not := range []string{"msftconnecttest", "svchost.exe"} {
		if strings.Contains(r.stdout, not) {
			t.Errorf("report shows background %q", not)
		}
	}
	if t.Failed() {
		t.Log(r.stdout)
	}
	// --json: the raw documents
	r = run(t, f, opts{}, "report", "j1", "--json", "--fail-on", "malicious")
	var b map[string]json.RawMessage
	if err := json.Unmarshal([]byte(r.stdout), &b); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"job", "artifacts", "behavior_report", "intel"} {
		if b[k] == nil {
			t.Errorf("report --json lacks %s", k)
		}
	}
	if r.code != cli.ExitVerdict {
		t.Errorf("report --fail-on: exit %d", r.code)
	}
}

func TestIOCs(t *testing.T) {
	f := fake.New()
	defer f.Close()
	richJob(f)
	r := run(t, f, opts{}, "iocs", "j1", "--format", "csv")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if !strings.HasPrefix(r.stdout, "kind,value,hits,sources\n") || !strings.Contains(r.stdout, `mutex,'=cmd|'/c calc'!A0,1`) {
		t.Fatalf("csv:\n%s", r.stdout)
	}
	r = run(t, f, opts{}, "iocs", "j1", "--kind", "domain", "--no-static", "--json")
	var list []map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &list); err != nil || len(list) != 1 || list[0]["value"] != "c2.bad.example" {
		t.Fatalf("filtered: %s", r.stdout)
	}
}

func TestFollowTimeline(t *testing.T) {
	f := fake.New()
	defer f.Close()
	richJob(f)
	r := run(t, f, opts{tty: true, env: map[string]string{"NO_COLOR": "1"}}, "follow", "j1")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{
		"start evil.exe[100]",
		"  start cmd.exe[200] from evil.exe[100]: cmd /c whoami",
		"    start whoami.exe[300] from cmd.exe[200]",
		"dns c2.bad.example A",
		"yara AgentTesla_v3",
		"Ended completed",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("timeline lacks %q", want)
		}
	}
	if strings.Contains(r.stdout, "noise.log") || strings.Contains(r.stdout, "msftconnecttest") {
		t.Error("timeline shows background events")
	}
	if t.Failed() {
		t.Log(r.stdout)
	}
	// piped: JSON lines, filtered by kind
	r = run(t, f, opts{}, "follow", "j1", "--kind", "net.dns")
	if n := strings.Count(r.stdout, "\n"); n != 2 {
		t.Fatalf("%d dns lines:\n%s", n, r.stdout)
	}
}

func TestSearchPaging(t *testing.T) {
	f := fake.New()
	defer f.Close()
	for i := 0; i < 7; i++ {
		completedJob(f, "j"+string(rune('a'+i)), "benign", 0)
	}
	r := run(t, f, opts{}, "search", "--limit", "3", "--all", "--format", "jsonl")
	if r.code != 0 || strings.Count(r.stdout, "\n") != 7 {
		t.Fatalf("exit %d: %s", r.code, r.stdout)
	}
	if n := len(f.Seen("api", "GET", "/v1/jobs")); n != 3 {
		t.Fatalf("%d pages, want 3", n)
	}
	if r := run(t, f, opts{}, "mine"); r.code != cli.ExitError || !strings.Contains(r.stderr, "API key") {
		t.Fatalf("mine without a key: %d %s", r.code, r.stderr)
	}
	r = run(t, f, opts{key: fake.Key}, "mine", "--json")
	if r.code != 0 {
		t.Fatalf("mine: %d %s", r.code, r.stderr)
	}
	if got := f.Seen("api", "GET", "/v1/jobs"); !strings.Contains(got[len(got)-1].Query, "mine=1") {
		t.Fatal("mine didn't ask for mine=1")
	}
}

func TestRerunAndAnalyzeChild(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.AddJob(map[string]any{"id": "p1", "state": "completed", "kind": "file", "filename": "orig.exe", "profile": "windows-10-22h2",
		"network": "internet", "timeout_secs": 300, "labels": []string{"case-1"}, "sample_sha": strings.Repeat("ab", 32)})
	f.Objects["samples/"+strings.Repeat("ab", 32)] = []byte("x")
	r := run(t, f, opts{key: fake.Key}, "rerun", "p1", "-n", "isolated", "--json")
	if r.code != 0 {
		t.Fatalf("rerun: %d %s", r.code, r.stderr)
	}
	fin := f.Seen("api", "POST", "/v1/jobs/finalize")
	var body struct {
		SHA256 string         `json:"sha256"`
		Spec   map[string]any `json:"spec"`
	}
	_ = json.Unmarshal(fin[0].Body, &body)
	if body.SHA256 != strings.Repeat("ab", 32) || body.Spec["network"] != "isolated" || body.Spec["profile"] != "windows-10-22h2" || body.Spec["parent_job_id"] != "p1" || body.Spec["timeout_secs"] != float64(300) {
		t.Fatalf("rerun finalize %s", fin[0].Body)
	}

	child := []byte("MZ child payload")
	sha := f.AddArtifact("p1", "dropped-file", `C:\Temp\stage2.exe`, child)
	f.AddEvent("p1", "telemetry.file.drop", map[string]any{"fields": map[string]any{"kind": "dropped-file", "name": "stage2.exe", "sha256": sha, "size": len(child)}})
	r = run(t, f, opts{key: fake.Key}, "analyze-child", "p1", sha, "--json", "-v")
	if r.code != 0 {
		t.Fatalf("analyze-child: %d %s", r.code, r.stderr)
	}
	var j map[string]any
	_ = json.Unmarshal([]byte(r.stdout), &j)
	if j["parent_job_id"] != "p1" || j["filename"] != "stage2.exe" || j["sample_sha"] != sha || j["profile"] != "windows-10-22h2" {
		t.Fatalf("child job %v", j)
	}
	if !bytes.Equal(f.Objects["samples/"+sha], child) {
		t.Fatal("child bytes not uploaded")
	}
	noLeak(t, f, r.stdout, r.stderr)
	// only dropped files run as children
	rep := f.AddArtifact("p1", "pcap", "capture.pcap", []byte("pcap"))
	if r := run(t, f, opts{key: fake.Key}, "analyze-child", "p1", rep); r.code == 0 {
		t.Fatal("a pcap was submitted as a child")
	}
}

func TestArchiveAndURL(t *testing.T) {
	f := fake.New()
	defer f.Close()
	path, _ := writeSample(t, "bundle.zip", 64)
	r := run(t, f, opts{key: fake.Key}, "submit", "--archive", "--password", "s3cret", path, "--json")
	if r.code != 0 {
		t.Fatalf("archive: %d %s", r.code, r.stderr)
	}
	fa := f.Seen("api", "POST", "/v1/jobs/finalize-archive")
	if len(fa) != 1 || !strings.Contains(string(fa[0].Body), `"password":"s3cret"`) || fa[0].Header.Get("X-Upload-Ticket") == "" {
		t.Fatalf("finalize-archive: %+v", fa)
	}
	r = run(t, f, opts{key: fake.Key}, "submit", "url", "https://example.com/x", "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"kind": "url"`) {
		t.Fatalf("url: %d %s %s", r.code, r.stdout, r.stderr)
	}
	if r := run(t, f, opts{key: fake.Key}, "submit", "url", "ftp://x"); r.code != cli.ExitUsage {
		t.Fatalf("ftp url: exit %d", r.code)
	}
}

func TestUsageExit(t *testing.T) {
	f := fake.New()
	defer f.Close()
	for _, args := range [][]string{{"nope"}, {"job"}, {"report", "a", "b"}, {"search", "--bogus"}, {"search", "--state", "weird"}} {
		if r := run(t, f, opts{}, args...); r.code != cli.ExitUsage {
			t.Errorf("%v: exit %d (%s)", args, r.code, r.stderr)
		}
	}
}

// Every sample is shared now: submit says so once on stderr, never sends
// share_sample, and --share-sample is a hidden, deprecated no-op.
func TestSubmitSharingNotice(t *testing.T) {
	f := fake.New()
	defer f.Close()
	a, _ := writeSample(t, "a.exe", 64)
	b, _ := writeSample(t, "b.exe", 64)
	r := run(t, f, opts{key: fake.Key}, "submit", a, b, "--json", "--share-sample")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	const note = "note: samples are shared publicly with VirusTotal; don't upload confidential files"
	if n := strings.Count(r.stderr, note); n != 1 {
		t.Fatalf("notice %d times in stderr:\n%s", n, r.stderr)
	}
	if strings.Count(r.stderr, "--share-sample is deprecated and does nothing") != 1 {
		t.Fatalf("no single deprecation line for --share-sample:\n%s", r.stderr)
	}
	if strings.Contains(r.stdout, "note:") || strings.Contains(r.stdout, "deprecated") {
		t.Fatalf("notice on stdout:\n%s", r.stdout)
	}
	fin := f.Seen("api", "POST", "/v1/jobs/finalize")
	if len(fin) != 2 {
		t.Fatalf("%d finalizes", len(fin))
	}
	for _, req := range fin {
		if strings.Contains(string(req.Body), "share_sample") {
			t.Fatalf("finalize sent share_sample: %s", req.Body)
		}
	}

	h := run(t, f, opts{}, "submit", "--help")
	if strings.Contains(h.stdout+h.stderr, "share-sample") {
		t.Fatalf("--share-sample still in the help:\n%s", h.stdout)
	}
}

// A URL has no sample to share: no notice.
func TestSubmitURLNoSharingNotice(t *testing.T) {
	f := fake.New()
	defer f.Close()
	r := run(t, f, opts{key: fake.Key}, "submit", "url", "https://example.com/", "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if strings.Contains(r.stderr, "shared") {
		t.Fatalf("notice for a URL:\n%s", r.stderr)
	}
}
