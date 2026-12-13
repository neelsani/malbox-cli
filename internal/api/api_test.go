// SPDX-License-Identifier: Apache-2.0

package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
	"git.neels.dev/neelsani/malbox-cli/internal/fake"
)

func client(t *testing.T, f *fake.Server, key string) (*api.Client, *[]time.Duration) {
	t.Helper()
	c, err := api.New(f.API.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	c.Sleep = func(ctx context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	return c, &waits
}

func sampleFile(t *testing.T, n int) (string, []byte) {
	t.Helper()
	b := make([]byte, n)
	_, _ = rand.Read(b)
	p := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, b
}

func noAuthOnStorage(t *testing.T, f *fake.Server) {
	t.Helper()
	for _, r := range f.All() {
		if r.Server == "s3" && r.Header.Get("Authorization") != "" {
			t.Fatalf("storage request %s %s carried Authorization", r.Method, r.Path)
		}
	}
}

func TestMultipartUpload(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.PartSize = 64 << 10
	old := api.MultipartThreshold
	api.MultipartThreshold = 100 << 10
	defer func() { api.MultipartThreshold = old }()

	path, data := sampleFile(t, 300<<10) // 5 parts of 64 KiB
	c, _ := client(t, f, fake.Key)
	up, err := api.Prepare(path)
	if err != nil {
		t.Fatal(err)
	}
	j, err := c.SubmitFile(context.Background(), up, api.Spec{Profile: "windows-10-22h2"}, api.UploadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if j.SampleSHA != up.SHA256 || j.Profile != "windows-10-22h2" {
		t.Fatalf("job %+v", j)
	}
	if puts := f.Seen("s3", "PUT", "/malbox/samples/"); len(puts) != 5 {
		t.Fatalf("%d part PUTs, want 5", len(puts))
	}
	if got := f.Seen("api", "POST", "/v1/jobs/finalize-multipart"); len(got) != 1 || got[0].Header.Get("X-Upload-Ticket") != "tkt-"+up.SHA256 {
		t.Fatalf("finalize-multipart not sent with the ticket: %+v", got)
	}
	if !bytes.Equal(f.Objects["samples/"+up.SHA256], data) {
		t.Fatal("assembled object differs")
	}
	noAuthOnStorage(t, f)
}

func TestRetry429HonoursRetryAfter(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.Fail429 = 2
	path, _ := sampleFile(t, 1000)
	c, waits := client(t, f, fake.Key)
	up, _ := api.Prepare(path)
	if _, err := c.SubmitFile(context.Background(), up, api.Spec{}, api.UploadOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(*waits) != 2 || (*waits)[0] != time.Second || (*waits)[1] != time.Second {
		t.Fatalf("waits %v, want two 1s (Retry-After)", *waits)
	}
	if n := len(f.Seen("api", "POST", "/v1/jobs/presign")); n != 3 {
		t.Fatalf("%d presigns, want 3", n)
	}
}

func TestRetryGivesUp(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.Fail429 = 100
	c, _ := client(t, f, fake.Key)
	c.MaxRetries = 2
	path, _ := sampleFile(t, 10)
	up, _ := api.Prepare(path)
	_, err := c.SubmitFile(context.Background(), up, api.Spec{}, api.UploadOptions{})
	if !api.IsStatus(err, 429) {
		t.Fatalf("err %v, want a 429", err)
	}
}

func TestDailyCapStops(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.CapReached = true
	c, waits := client(t, f, fake.Key)
	path, _ := sampleFile(t, 10)
	up, _ := api.Prepare(path)
	_, err := c.SubmitFile(context.Background(), up, api.Spec{}, api.UploadOptions{})
	var ce *api.CapError
	if !errors.As(err, &ce) {
		t.Fatalf("err %v, want CapError", err)
	}
	if !strings.Contains(ce.Error(), "200 of 200") {
		t.Fatalf("message %q", ce.Error())
	}
	if len(*waits) != 0 || len(f.Seen("api", "POST", "/v1/jobs/finalize")) != 1 {
		t.Fatal("the daily cap was retried")
	}
}

func TestRedirectToOtherHostDropsKey(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.AddJob(map[string]any{"id": "j1", "state": "completed", "kind": "file"})
	sha := f.AddArtifact("j1", "behavior-report", "behavior-report.json", []byte(`{"tags":[],"verdict":{"label":"benign"}}`))
	c, _ := client(t, f, fake.Key)
	var out map[string]any
	if err := c.ArtifactJSON(context.Background(), "j1", sha, &out); err != nil {
		t.Fatal(err)
	}
	if len(f.Seen("s3", "GET", "/malbox/jobs/j1")) != 1 {
		t.Fatal("artifact not fetched from storage")
	}
	noAuthOnStorage(t, f)
	if got := f.Seen("api", "GET", "/v1/jobs/j1/artifacts/"); got[0].Header.Get("Authorization") != "Bearer "+fake.Key {
		t.Fatal("the API request lacked the key")
	}
}

func TestKeyRefusedOverPlainHTTP(t *testing.T) {
	if _, err := api.New("http://malbox.example.com", fake.Key); err == nil {
		t.Fatal("a key was allowed over plain HTTP to a remote host")
	}
	if _, err := api.New("http://malbox.example.com", ""); err != nil {
		t.Fatal("anonymous plain HTTP refused:", err)
	}
}

func TestKeyNotInTransportErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, _ := w.(http.Hijacker)
		conn, _, _ := hj.Hijack()
		conn.Close()
	}))
	defer srv.Close()
	c, err := api.New(srv.URL, fake.Key)
	if err != nil {
		t.Fatal(err)
	}
	c.MaxRetries = 0
	var logs bytes.Buffer
	c.Log = func(format string, args ...any) {
		logs.WriteString(c.Redact(strings.TrimSpace(fmtS(format, args...))) + "\n")
	}
	_, err = c.Job(context.Background(), "x")
	if err == nil {
		t.Fatal("no error")
	}
	if strings.Contains(err.Error(), fake.Key) || strings.Contains(logs.String(), fake.Key) || strings.Contains(logs.String(), "c2VjcmV0") {
		t.Fatal("key leaked")
	}
}

func TestVerdictRank(t *testing.T) {
	for label, want := range map[string]int{"": api.RankNone, "benign": api.RankBenign, "suspicious": api.RankSuspicious, "malicious": api.RankMalicious, "Lumma": api.RankMalicious} {
		if got := (&api.Verdict{Label: label}).Rank(); got != want {
			t.Errorf("%q: rank %d, want %d", label, got, want)
		}
	}
	if (*api.Verdict)(nil).Rank() != api.RankNone {
		t.Error("nil verdict")
	}
}

func TestMatchKind(t *testing.T) {
	cases := []struct {
		kind, raw, filter string
		want              bool
	}{
		{"net.dns", "telemetry.net.dns", "net.dns", true},
		{"net.dns", "telemetry.net.dns", "net.", true},
		{"net.dns", "telemetry.net.dns", "net*", true},
		{"net.dns", "telemetry.net.dns", "net", true},
		{"net.dns", "telemetry.net.dns", "proc.", false},
		{"yara.match", "yara_hit", "yara_hit", true},
		{"proc.start", "telemetry.proc.start", "proc.exit", false},
	}
	for _, c := range cases {
		if got := api.MatchKind(c.kind, c.raw, []string{c.filter}); got != c.want {
			t.Errorf("MatchKind(%s, %s) = %v", c.kind, c.filter, got)
		}
	}
}

func fmtS(format string, args ...any) string { return fmt.Sprintf(format, args...) }

func TestStorageGetRetries(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.AddJob(map[string]any{"id": "j1", "state": "completed", "kind": "file"})
	sha := f.AddArtifact("j1", "static-report", "static-report.json", []byte(`{}`))
	f.S3Fail = 2
	c, waits := client(t, f, "")
	var out map[string]any
	if err := c.ArtifactJSON(context.Background(), "j1", sha, &out); err != nil {
		t.Fatal(err)
	}
	if len(*waits) != 2 {
		t.Fatalf("%d waits, want 2", len(*waits))
	}
}

func TestExchangeAuthorizationCode(t *testing.T) {
	f := fake.New()
	defer f.Close()
	c, _ := client(t, f, "")
	const verifier, redirect = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "http://127.0.0.1:4242/callback"
	code := f.IssueAuthCode("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", redirect)
	g, err := c.ExchangeAuthorizationCode(context.Background(), code, verifier, redirect)
	if err != nil || g.APIKey != fake.Key || g.User.GithubLogin != "analyst" {
		t.Fatalf("grant %+v, err %v", g, err)
	}
	// used: a typed invalid_grant
	_, err = c.ExchangeAuthorizationCode(context.Background(), code, verifier, redirect)
	var ge *api.GrantError
	if !errors.As(err, &ge) || ge.Code != api.GrantInvalid || !api.IsStatus(err, 400) {
		t.Fatalf("replay: %v", err)
	}
	_, err = c.ExchangeAuthorizationCode(context.Background(), "", verifier, redirect)
	if !errors.As(err, &ge) || ge.Code != api.GrantInvalidRequest {
		t.Fatalf("no code: %v", err)
	}
}

func TestExchangeAuthorizationCodeNeverRetried(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c, err := api.New(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	if _, err := c.ExchangeAuthorizationCode(context.Background(), "c", "v", "http://127.0.0.1:1/callback"); !api.IsStatus(err, 429) {
		t.Fatalf("err %v, want the 429", err)
	}
	if n != 1 {
		t.Fatalf("%d exchanges, want 1", n)
	}
}
