// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"git.neels.dev/neelsani/malbox-cli/internal/cli"
	"git.neels.dev/neelsani/malbox-cli/internal/config"
	"git.neels.dev/neelsani/malbox-cli/internal/fake"
)

// page is the browser's view of one callback request.
type page struct {
	status int
	header http.Header
	body   string
}

// browser plays the user's browser in a loopback sign-in: it checks the
// authorize URL login opened, then makes the callback requests its steps
// name, in order, in the background like a real browser.
//
//	approve        the web UI approved: ?code=<a code the fake issued>&state=…
//	deny           ?error=access_denied&state=…
//	wrong-state    an approved code with a state that isn't login's
//	no-state       an approved code without a state
//	bad-challenge  a code the fake bound to another PKCE challenge
//	probe          requests besides GET /callback, which must 404
type browser struct {
	t     *testing.T
	f     *fake.Server
	steps []string
	// openErr is the opener's error for the authorize URL.
	openErr error

	mu       sync.Mutex
	params   url.Values
	codes    []string // codes issued, in order
	pages    []page
	probes   []int // the probes' statuses
	done     chan struct{}
	authURLs int
}

func newBrowser(t *testing.T, f *fake.Server, steps ...string) *browser {
	return &browser{t: t, f: f, steps: steps, done: make(chan struct{})}
}

var (
	redirectRE  = regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]+/callback$`)
	b64url43    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	stateRE     = regexp.MustCompile(`^[A-Za-z0-9._~-]{8,128}$`)
	plainClient = &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
)

func (b *browser) open(raw string) error {
	if !strings.HasPrefix(raw, b.f.API.URL+"/device/authorize?") {
		// the device flow's verification page
		return nil
	}
	b.mu.Lock()
	b.authURLs++
	b.mu.Unlock()
	if b.openErr != nil {
		close(b.done)
		return b.openErr
	}
	u, err := url.Parse(raw)
	if err != nil {
		b.t.Errorf("authorize URL %q: %v", raw, err)
		return nil
	}
	q := u.Query()
	host, _ := os.Hostname()
	switch {
	case q.Get("response_type") != "code", q.Get("client_name") != "malbox-cli", q.Get("hostname") != host,
		!redirectRE.MatchString(q.Get("redirect_uri")), q.Get("code_challenge_method") != "S256",
		!b64url43.MatchString(q.Get("code_challenge")), !stateRE.MatchString(q.Get("state")):
		b.t.Errorf("authorize URL params %v", q)
	}
	b.mu.Lock()
	b.params = q
	b.mu.Unlock()
	go b.play(q)
	return nil
}

func (b *browser) play(q url.Values) {
	defer close(b.done)
	redirect, state, challenge := q.Get("redirect_uri"), q.Get("state"), q.Get("code_challenge")
	get := func(v url.Values) {
		resp, err := plainClient.Get(redirect + "?" + v.Encode())
		if err != nil {
			b.t.Errorf("callback: %v", err)
			return
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		b.mu.Lock()
		b.pages = append(b.pages, page{resp.StatusCode, resp.Header, string(body)})
		b.mu.Unlock()
	}
	issue := func(challenge string) string {
		code := b.f.IssueAuthCode(challenge, redirect)
		b.mu.Lock()
		b.codes = append(b.codes, code)
		b.mu.Unlock()
		return code
	}
	for _, step := range b.steps {
		switch step {
		case "approve":
			get(url.Values{"code": {issue(challenge)}, "state": {state}})
		case "deny":
			get(url.Values{"error": {"access_denied"}, "state": {state}})
		case "wrong-state":
			get(url.Values{"code": {issue(challenge)}, "state": {state[:len(state)-1] + "x"}})
		case "no-state":
			get(url.Values{"code": {issue(challenge)}})
		case "bad-challenge":
			sum := sha256.Sum256([]byte("not the verifier"))
			get(url.Values{"code": {issue(base64.RawURLEncoding.EncodeToString(sum[:]))}, "state": {state}})
		case "probe":
			base := strings.TrimSuffix(redirect, "/callback")
			for _, req := range []struct{ method, path string }{
				{"GET", "/"}, {"GET", "/favicon.ico"}, {"GET", "/callback/"}, {"GET", "/callbackx"},
				{"POST", "/callback?state=" + url.QueryEscape(state)}, {"HEAD", "/callback"},
			} {
				r, _ := http.NewRequest(req.method, base+req.path, nil)
				resp, err := plainClient.Do(r)
				if err != nil {
					b.t.Errorf("probe %s %s: %v", req.method, req.path, err)
					continue
				}
				resp.Body.Close()
				b.mu.Lock()
				b.probes = append(b.probes, resp.StatusCode)
				b.mu.Unlock()
			}
		}
	}
}

// wait is the browser's requests, once all are answered.
func (b *browser) wait() *browser {
	b.t.Helper()
	select {
	case <-b.done:
	case <-time.After(10 * time.Second):
		b.t.Fatal("the browser never finished")
	}
	return b
}

func loopbackRun(t *testing.T, f *fake.Server, b *browser, env map[string]string, args ...string) result {
	t.Helper()
	r := run(t, f, opts{env: env, opened: new([]string), browser: b.open}, append([]string{"login"}, args...)...)
	if b.authURLs > 0 {
		b.wait()
	}
	return r
}

// exchanges is the code exchanges the fake saw, decoded.
func exchanges(t *testing.T, f *fake.Server) []map[string]string {
	t.Helper()
	var out []map[string]string
	for _, req := range f.Seen("api", "POST", "/v1/device/authorize/token") {
		var b map[string]string
		if err := json.Unmarshal(req.Body, &b); err != nil {
			t.Fatal(err)
		}
		if req.Header.Get("Authorization") != "" {
			t.Fatal("the code exchange carried an Authorization header")
		}
		out = append(out, b)
	}
	return out
}

func TestLoginLoopback(t *testing.T) {
	f := fake.New()
	defer f.Close()
	cfg, env := loginEnv(t)
	b := newBrowser(t, f, "approve")
	r := run(t, f, opts{tty: true, env: env, opened: new([]string), browser: b.open}, "login", "--api", f.API.URL)
	b.wait()
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	st, err := os.Stat(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v", st.Mode().Perm())
	}
	file, err := config.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if file.APIKey != fake.Key || file.API != f.API.URL {
		t.Fatalf("stored %+v", file)
	}
	if !strings.Contains(r.stderr, "Signing in with your browser") || !strings.Contains(r.stderr, "signed in as analyst") {
		t.Fatalf("stderr:\n%s", r.stderr)
	}
	if strings.Contains(r.stderr, "one-time code") || len(f.Seen("api", "POST", "/v1/device/code")) != 0 {
		t.Fatalf("the device flow ran:\n%s", r.stderr)
	}
	if want := "saved key mbx_0123456789ab… to " + cfg + "\n"; r.stdout != want {
		t.Fatalf("stdout %q, want %q", r.stdout, want)
	}
	if len(b.pages) != 1 {
		t.Fatalf("%d callback pages", len(b.pages))
	}
	p := b.pages[0]
	if p.status != 200 || !strings.Contains(p.body, "Signed in to malbox as analyst. You can close this tab.") ||
		p.header.Get("Content-Type") != "text/html; charset=utf-8" || p.header.Get("Cache-Control") != "no-store" ||
		p.header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("success page %d %v\n%s", p.status, p.header, p.body)
	}
	if strings.Contains(p.body, b.codes[0]) || strings.Contains(p.body, "mbx_") {
		t.Fatalf("the page shows the code or key:\n%s", p.body)
	}
	ex := exchanges(t, f)
	if len(ex) != 1 || ex[0]["code"] != b.codes[0] || ex[0]["redirect_uri"] != b.params.Get("redirect_uri") || ex[0]["code_verifier"] == "" {
		t.Fatalf("exchanges %v, code %s", ex, b.codes[0])
	}
	noLeak(t, f, r.stdout, r.stderr)
	// the minted key works afterwards, and wasn't revoked by a replay
	r = run(t, f, opts{env: map[string]string{"MALBOX_CONFIG": cfg}}, "whoami", "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"login": "analyst"`) {
		t.Fatalf("whoami with the new key: %d %s %s", r.code, r.stdout, r.stderr)
	}
}

func TestLoginLoopbackPKCE(t *testing.T) {
	f := fake.New()
	defer f.Close()
	_, env := loginEnv(t)
	b := newBrowser(t, f, "approve")
	if r := loopbackRun(t, f, b, env); r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	ex := exchanges(t, f)
	if len(ex) != 1 {
		t.Fatalf("%d exchanges", len(ex))
	}
	v := ex[0]["code_verifier"]
	if !b64url43.MatchString(v) {
		t.Fatalf("verifier %q isn't 43 base64url characters", v)
	}
	sum := sha256.Sum256([]byte(v))
	if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != b.params.Get("code_challenge") {
		t.Fatalf("S256(verifier) %s, challenge in the URL %s", got, b.params.Get("code_challenge"))
	}
	// another login, other secrets
	f2 := fake.New()
	defer f2.Close()
	b2 := newBrowser(t, f2, "approve")
	if r := loopbackRun(t, f2, b2, env); r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if b2.params.Get("state") == b.params.Get("state") || exchanges(t, f2)[0]["code_verifier"] == v {
		t.Fatal("state or verifier repeated across logins")
	}
}

func TestLoginLoopbackRedirectURI(t *testing.T) {
	f := fake.New()
	defer f.Close()
	_, env := loginEnv(t)
	var port int
	listen := func(network, addr string) (net.Listener, error) {
		if network != "tcp" || addr != "127.0.0.1:0" {
			t.Errorf("listen %s %s", network, addr)
		}
		ln, err := net.Listen(network, addr)
		if err == nil {
			port = ln.Addr().(*net.TCPAddr).Port
		}
		return ln, err
	}
	b := newBrowser(t, f, "approve")
	r := run(t, f, opts{env: env, opened: new([]string), browser: b.open, listen: listen}, "login")
	b.wait()
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	want := "http://127.0.0.1:" + strconv.Itoa(port) + "/callback"
	if got := b.params.Get("redirect_uri"); got != want {
		t.Fatalf("redirect_uri in the URL %q, want %q", got, want)
	}
	if ex := exchanges(t, f); len(ex) != 1 || ex[0]["redirect_uri"] != want {
		t.Fatalf("exchanges %v, want redirect_uri %q", ex, want)
	}
}

func TestLoginLoopbackStateMismatch(t *testing.T) {
	t.Run("then the right one", func(t *testing.T) {
		f := fake.New()
		defer f.Close()
		cfg, env := loginEnv(t)
		b := newBrowser(t, f, "wrong-state", "no-state", "approve")
		r := loopbackRun(t, f, b, env)
		if r.code != 0 {
			t.Fatalf("exit %d\n%s", r.code, r.stderr)
		}
		if len(b.pages) != 3 {
			t.Fatalf("%d pages", len(b.pages))
		}
		for _, p := range b.pages[:2] {
			if p.status != 400 || !strings.Contains(p.body, "state mismatch") {
				t.Fatalf("stray callback answered %d\n%s", p.status, p.body)
			}
		}
		if b.pages[2].status != 200 {
			t.Fatalf("right callback answered %d", b.pages[2].status)
		}
		ex := exchanges(t, f)
		if len(ex) != 1 || ex[0]["code"] != b.codes[2] {
			t.Fatalf("exchanged %v; only %s should be", ex, b.codes[2])
		}
		if file, _ := config.Load(cfg); file.APIKey != fake.Key {
			t.Fatal("key not saved")
		}
	})
	t.Run("then nothing", func(t *testing.T) {
		f := fake.New()
		defer f.Close()
		cfg, env := loginEnv(t)
		b := newBrowser(t, f, "wrong-state")
		r := run(t, f, opts{env: env, opened: new([]string), browser: b.open, loopbackTimeout: 500 * time.Millisecond}, "login")
		b.wait()
		if r.code != 0 {
			t.Fatalf("exit %d\n%s", r.code, r.stderr)
		}
		if len(b.pages) != 1 || b.pages[0].status != 400 {
			t.Fatalf("pages %+v", b.pages)
		}
		if n := len(exchanges(t, f)); n != 0 {
			t.Fatalf("%d exchanges", n)
		}
		if !strings.Contains(r.stderr, "No answer from the browser") || !strings.Contains(r.stderr, "one-time code: "+fake.UserCode) {
			t.Fatalf("stderr:\n%s", r.stderr)
		}
		if file, _ := config.Load(cfg); file.APIKey != fake.Key {
			t.Fatal("key not saved")
		}
	})
}

func TestLoginLoopbackDenied(t *testing.T) {
	f := fake.New()
	defer f.Close()
	cfg, env := loginEnv(t)
	b := newBrowser(t, f, "deny")
	r := loopbackRun(t, f, b, env)
	if r.code != cli.ExitError || !strings.Contains(r.stderr, "denied in the browser; nothing was saved") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	noConfig(t, cfg)
	if n := len(exchanges(t, f)); n != 0 {
		t.Fatalf("%d exchanges", n)
	}
	if len(f.Seen("api", "POST", "/v1/device/code")) != 0 {
		t.Fatal("fell back to the device flow")
	}
	if len(b.pages) != 1 || !strings.Contains(b.pages[0].body, "denied") {
		t.Fatalf("pages %+v", b.pages)
	}
}

func TestLoginLoopbackInvalidGrant(t *testing.T) {
	f := fake.New()
	defer f.Close()
	cfg, env := loginEnv(t)
	b := newBrowser(t, f, "bad-challenge")
	r := loopbackRun(t, f, b, env)
	if r.code != cli.ExitError || !strings.Contains(r.stderr, "invalid_grant") || !strings.Contains(r.stderr, "nothing was saved") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	noConfig(t, cfg)
	if n := len(exchanges(t, f)); n != 1 {
		t.Fatalf("%d exchanges, want exactly 1", n)
	}
	if len(f.Seen("api", "POST", "/v1/device/code")) != 0 {
		t.Fatal("fell back to the device flow")
	}
	if len(b.pages) != 1 || !strings.Contains(b.pages[0].body, "Sign-in failed") || strings.Contains(b.pages[0].body, "Signed in") {
		t.Fatalf("pages %+v", b.pages)
	}
}

func TestLoginLoopbackOtherPaths404(t *testing.T) {
	f := fake.New()
	defer f.Close()
	_, env := loginEnv(t)
	b := newBrowser(t, f, "probe", "approve")
	if r := loopbackRun(t, f, b, env); r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if len(b.probes) != 6 {
		t.Fatalf("probes %v", b.probes)
	}
	for _, s := range b.probes {
		if s != 404 {
			t.Fatalf("probes answered %v, want all 404", b.probes)
		}
	}
	if len(b.pages) != 1 || b.pages[0].status != 200 {
		t.Fatalf("pages %+v", b.pages)
	}
}

func TestLoginFallsBackToDevice(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		env     map[string]string
		listen  func(string, string) (net.Listener, error)
		openErr error
		steps   []string
		// authorize: the authorize URL was opened; verify: the device
		// flow's page was opened too
		authorize, verify bool
		stderr            string
	}{
		{name: "--no-browser", args: []string{"--no-browser"}, stderr: "(--no-browser)"},
		{name: "--device", args: []string{"--device"}, verify: true, stderr: "(--device)"},
		{name: "SSH_CONNECTION", env: map[string]string{"SSH_CONNECTION": "10.0.0.2 51234 10.0.0.1 22"}, stderr: "no display"},
		{name: "SSH_TTY", env: map[string]string{"SSH_TTY": "/dev/pts/3"}, stderr: "no display"},
		{name: "bind failure", listen: func(string, string) (net.Listener, error) {
			return nil, errors.New("bind: address already in use")
		}, verify: true, stderr: "Couldn't listen on 127.0.0.1 for the browser (bind: address already in use); sign in with a one-time code instead:"},
		{name: "open failure", openErr: errors.New("no opener"), authorize: true,
			stderr: "Couldn't open a browser (no opener); sign in with a one-time code instead:"},
		{name: "timeout", steps: []string{}, authorize: true, stderr: "No answer from the browser in 300ms; sign in with a one-time code instead:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fake.New()
			defer f.Close()
			cfg, env := loginEnv(t)
			for k, v := range tc.env {
				env[k] = v
			}
			b := newBrowser(t, f, tc.steps...)
			b.openErr = tc.openErr
			var opened []string
			r := run(t, f, opts{env: env, opened: &opened, browser: b.open, listen: tc.listen, loopbackTimeout: 300 * time.Millisecond},
				append([]string{"login"}, tc.args...)...)
			if b.authURLs > 0 {
				b.wait()
			}
			if r.code != 0 {
				t.Fatalf("exit %d\n%s", r.code, r.stderr)
			}
			if !strings.Contains(r.stderr, tc.stderr) || !strings.Contains(r.stderr, "one-time code: "+fake.UserCode) ||
				!strings.Contains(r.stderr, "signed in as analyst") {
				t.Fatalf("stderr:\n%s", r.stderr)
			}
			if got := b.authURLs > 0; got != tc.authorize {
				t.Fatalf("authorize URL opened: %v, want %v (opened %v)", got, tc.authorize, opened)
			}
			verify := slices.Contains(opened, f.API.URL+"/device?code="+fake.UserCode)
			if verify != tc.verify {
				t.Fatalf("verification page opened: %v, want %v (opened %v)", verify, tc.verify, opened)
			}
			if !verify && !strings.Contains(r.stderr, "Then open: "+f.API.URL+"/device\n") {
				t.Fatalf("no URL printed:\n%s", r.stderr)
			}
			if n := len(exchanges(t, f)); n != 0 {
				t.Fatalf("%d code exchanges", n)
			}
			if file, _ := config.Load(cfg); file.APIKey != fake.Key {
				t.Fatal("key not saved")
			}
			if !strings.Contains(r.stdout, `"key_prefix": "mbx_0123456789ab"`) {
				t.Fatalf("stdout %s", r.stdout)
			}
			noLeak(t, f, r.stdout, r.stderr)
		})
	}
}

func TestLoginLoopbackNeverPrintsSecrets(t *testing.T) {
	for _, mode := range [][]string{{}, {"--json"}, {"-v"}, {"--format", "jsonl", "-v"}} {
		f := fake.New()
		cfg, env := loginEnv(t)
		b := newBrowser(t, f, "approve")
		r := run(t, f, opts{tty: true, env: env, opened: new([]string), browser: b.open}, append([]string{"login"}, mode...)...)
		b.wait()
		f.Close()
		if r.code != 0 {
			t.Fatalf("%v: exit %d\n%s", mode, r.code, r.stderr)
		}
		noLeak(t, f, r.stdout, r.stderr)
		ex := exchanges(t, f)
		if len(ex) != 1 {
			t.Fatalf("%v: %d exchanges", mode, len(ex))
		}
		for _, secret := range []string{ex[0]["code"], ex[0]["code_verifier"]} {
			if secret == "" || strings.Contains(r.stdout, secret) || strings.Contains(r.stderr, secret) {
				t.Fatalf("%v: output shows the code or verifier %q:\n%s%s", mode, secret, r.stdout, r.stderr)
			}
		}
		if len(mode) > 0 && mode[0] == "--json" {
			var out map[string]any
			if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
				t.Fatalf("--json: %v\n%s", err, r.stdout)
			}
			if out["login"] != "analyst" || out["key_prefix"] != "mbx_0123456789ab" || out["config_file"] != cfg {
				t.Fatalf("--json: %v", out)
			}
		}
		if slices.Contains(mode, "-v") && !strings.Contains(r.stderr, "/v1/device/authorize/token") {
			t.Fatalf("-v logged no exchange:\n%s", r.stderr)
		}
	}
}

func TestLoginLoopbackReplayRevokes(t *testing.T) {
	// the fake's contract the CLI relies on: a code works once, and a
	// replay revokes the key it minted
	f := fake.New()
	defer f.Close()
	sum := sha256.Sum256([]byte("verifier"))
	redirect := "http://127.0.0.1:1/callback"
	code := f.IssueAuthCode(base64.RawURLEncoding.EncodeToString(sum[:]), redirect)
	body, _ := json.Marshal(map[string]string{"code": code, "code_verifier": "verifier", "redirect_uri": redirect})
	for i, want := range []int{200, 400} {
		resp, err := http.Post(f.API.URL+"/v1/device/authorize/token", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("exchange %d: %d, want %d", i, resp.StatusCode, want)
		}
	}
	if !f.Revoked {
		t.Fatal("the replay didn't revoke the key")
	}
}
