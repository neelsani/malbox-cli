// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"git.neels.dev/neelsani/malbox-cli/internal/cli"
	"git.neels.dev/neelsani/malbox-cli/internal/config"
	"git.neels.dev/neelsani/malbox-cli/internal/fake"
)

// loginEnv is a config path in a fresh directory and an environment with
// a display, so the browser opener may run on any OS.
func loginEnv(t *testing.T) (string, map[string]string) {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "malbox", "config.json")
	return cfg, map[string]string{"MALBOX_CONFIG": cfg, "DISPLAY": ":0"}
}

func noConfig(t *testing.T, cfg string) {
	t.Helper()
	if _, err := os.Stat(cfg); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("config file written: %v", err)
	}
}

func TestLoginSavesKey(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.DeviceAnswers = []string{"pending", "approve"}
	cfg, env := loginEnv(t)
	// a stale key in the environment: login must not send it
	env["MALBOX_API_KEY"] = "mbx_ffffffffffff_bm90LXRoZS1rZXktYXQtYWxsLW5vdC10aGUta2V5LWF0LWFs"
	var opened []string
	r := run(t, f, opts{tty: true, env: env, opened: &opened}, "login", "--device", "--api", f.API.URL)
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
	if !strings.Contains(r.stderr, "one-time code: "+fake.UserCode) || !strings.Contains(r.stderr, "signed in as analyst") ||
		!strings.Contains(r.stderr, "MALBOX_API_KEY is set") {
		t.Fatalf("stderr:\n%s", r.stderr)
	}
	if want := "saved key mbx_0123456789ab… to " + cfg + "\n"; r.stdout != want {
		t.Fatalf("stdout %q, want %q", r.stdout, want)
	}
	noLeak(t, f, r.stdout, r.stderr)
	if want := []string{f.API.URL + "/device?code=" + fake.UserCode}; !reflect.DeepEqual(opened, want) {
		t.Fatalf("opened %v, want %v", opened, want)
	}
	code := f.Seen("api", "POST", "/v1/device/code")
	if len(code) != 1 {
		t.Fatalf("%d device/code requests", len(code))
	}
	var body map[string]string
	_ = json.Unmarshal(code[0].Body, &body)
	if body["client_name"] != "malbox-cli" {
		t.Fatalf("device/code body %v", body)
	}
	for _, req := range f.Seen("api", "POST", "/v1/device/") {
		if req.Header.Get("Authorization") != "" {
			t.Fatalf("%s carried an Authorization header", req.Path)
		}
	}
	if n := len(f.Seen("api", "POST", "/v1/device/token")); n != 2 {
		t.Fatalf("%d token polls, want 2", n)
	}
	// the minted key works afterwards
	r = run(t, f, opts{env: map[string]string{"MALBOX_CONFIG": cfg}}, "whoami", "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"login": "analyst"`) {
		t.Fatalf("whoami with the new key: %d %s %s", r.code, r.stdout, r.stderr)
	}
}

func TestLoginDenied(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.DeviceAnswers = []string{"pending", "deny"}
	cfg, env := loginEnv(t)
	r := run(t, f, opts{env: env, opened: new([]string)}, "login", "--device")
	if r.code != cli.ExitError || !strings.Contains(r.stderr, "denied") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	noConfig(t, cfg)
}

func TestLoginExpired(t *testing.T) {
	t.Run("server", func(t *testing.T) {
		f := fake.New()
		defer f.Close()
		f.DeviceAnswers = []string{"pending", "expired"}
		cfg, env := loginEnv(t)
		r := run(t, f, opts{env: env, opened: new([]string)}, "login", "--device")
		if r.code != cli.ExitError || !strings.Contains(r.stderr, "expired") || !strings.Contains(r.stderr, "malbox login") {
			t.Fatalf("exit %d\n%s", r.code, r.stderr)
		}
		noConfig(t, cfg)
	})
	t.Run("local deadline", func(t *testing.T) {
		f := fake.New()
		defer f.Close()
		f.DeviceAnswers = []string{"pending"}
		f.DeviceExpiresIn = 12
		cfg, env := loginEnv(t)
		r := run(t, f, opts{env: env, opened: new([]string)}, "login", "--device")
		if r.code != cli.ExitError || !strings.Contains(r.stderr, "expired") {
			t.Fatalf("exit %d\n%s", r.code, r.stderr)
		}
		// polls at 5s and 10s; 15s is past expires_in
		if n := len(f.Seen("api", "POST", "/v1/device/token")); n != 2 {
			t.Fatalf("%d polls, want 2", n)
		}
		noConfig(t, cfg)
	})
	t.Run("already delivered", func(t *testing.T) {
		f := fake.New()
		defer f.Close()
		_, env := loginEnv(t)
		if r := run(t, f, opts{env: env, opened: new([]string)}, "login", "--device"); r.code != 0 {
			t.Fatalf("exit %d\n%s", r.code, r.stderr)
		}
		// the fake refuses a second delivery of the same code
		dc := f.Seen("api", "POST", "/v1/device/token")[0].Body
		resp, err := f.API.Client().Post(f.API.URL+"/v1/device/token", "application/json", strings.NewReader(string(dc)))
		if err != nil {
			t.Fatal(err)
		}
		var b map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&b)
		resp.Body.Close()
		if resp.StatusCode != 400 || b["code"] != "expired_token" {
			t.Fatalf("second poll: %d %v", resp.StatusCode, b)
		}
	})
}

func TestLoginSlowDown(t *testing.T) {
	s := time.Second
	for _, tc := range []struct {
		name     string
		interval int // the slow_down body's interval (fake knob)
		want     []time.Duration
	}{
		{"with interval", 0, []time.Duration{5 * s, 5 * s, 10 * s, 10 * s}},
		{"without interval", -1, []time.Duration{5 * s, 5 * s, 10 * s, 10 * s}},
		{"larger interval", 30, []time.Duration{5 * s, 5 * s, 30 * s, 30 * s}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fake.New()
			defer f.Close()
			f.DeviceAnswers = []string{"pending", "slow_down", "pending", "approve"}
			f.DeviceSlowDownInterval = tc.interval
			_, env := loginEnv(t)
			var sleeps []time.Duration
			r := run(t, f, opts{env: env, opened: new([]string), sleeps: &sleeps}, "login", "--device")
			if r.code != 0 {
				t.Fatalf("exit %d\n%s", r.code, r.stderr)
			}
			if !reflect.DeepEqual(sleeps, tc.want) {
				t.Fatalf("waits %v, want %v", sleeps, tc.want)
			}
			if n := len(f.DevicePolls); n != 4 {
				t.Fatalf("%d polls", n)
			}
		})
	}
}

func TestLoginNoBrowser(t *testing.T) {
	f := fake.New()
	defer f.Close()
	_, env := loginEnv(t)
	var opened []string
	r := run(t, f, opts{env: env, opened: &opened}, "login", "--no-browser")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if len(opened) != 0 {
		t.Fatalf("opened %v", opened)
	}
	if !strings.Contains(r.stderr, "Then open: "+f.API.URL+"/device\n") {
		t.Fatalf("no URL printed:\n%s", r.stderr)
	}
	if runtime.GOOS == "linux" {
		// without DISPLAY or WAYLAND_DISPLAY there is nothing to open
		delete(env, "DISPLAY")
		r = run(t, f, opts{env: env, opened: &opened}, "login")
		if r.code != 0 || len(opened) != 0 || !strings.Contains(r.stderr, "Then open: ") {
			t.Fatalf("exit %d, opened %v\n%s", r.code, opened, r.stderr)
		}
	}
}

func TestLoginCrossOriginNotOpened(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.DeviceVerificationComplete = "https://malbox.example.net/device?code=" + fake.UserCode
	_, env := loginEnv(t)
	var opened []string
	r := run(t, f, opts{env: env, opened: &opened}, "login", "--device")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if len(opened) != 0 {
		t.Fatalf("opened %v", opened)
	}
	if !strings.Contains(r.stderr, "not opening https://malbox.example.net/") || !strings.Contains(r.stderr, "Then open: "+f.API.URL+"/device\n") {
		t.Fatalf("stderr:\n%s", r.stderr)
	}
}

func TestLoginNeverPrintsKey(t *testing.T) {
	for _, mode := range [][]string{{}, {"--json"}, {"-v"}, {"--format", "jsonl", "-v"}} {
		f := fake.New()
		_, env := loginEnv(t)
		r := run(t, f, opts{tty: true, env: env, opened: new([]string)}, append([]string{"login", "--device"}, mode...)...)
		f.Close()
		if r.code != 0 {
			t.Fatalf("%v: exit %d\n%s", mode, r.code, r.stderr)
		}
		noLeak(t, f, r.stdout, r.stderr)
		if len(mode) > 0 && mode[0] == "--json" {
			var out map[string]any
			if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
				t.Fatalf("--json: %v\n%s", err, r.stdout)
			}
			if out["login"] != "analyst" || out["key_prefix"] != "mbx_0123456789ab" || out["user_id"] != float64(7) ||
				out["api"] != f.API.URL || out["config_file"] != env["MALBOX_CONFIG"] {
				t.Fatalf("--json: %v", out)
			}
		}
		if slices.Contains(mode, "-v") && !strings.Contains(r.stderr, "/v1/device/token") {
			t.Fatalf("-v logged no requests:\n%s", r.stderr)
		}
	}
}

func storedConfig(t *testing.T, f *fake.Server) string {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := config.Save(cfg, &config.File{APIKey: fake.Key, API: f.API.URL}); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestLogoutRevokesAndClears(t *testing.T) {
	f := fake.New()
	defer f.Close()
	cfg := storedConfig(t, f)
	env := map[string]string{"MALBOX_CONFIG": cfg}
	r := run(t, f, opts{tty: true, env: env}, "logout")
	if r.code != 0 || r.stdout != "logged out; revoked key mbx_0123456789ab…\n" {
		t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	del := f.Seen("api", "DELETE", "/v1/auth/key")
	if len(del) != 1 || del[0].Header.Get("Authorization") != "Bearer "+fake.Key || !f.Revoked {
		t.Fatalf("revoke: %+v revoked=%v", del, f.Revoked)
	}
	file, err := config.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if file.APIKey != "" || file.API != f.API.URL {
		t.Fatalf("config after logout %+v", file)
	}
	noLeak(t, f, r.stdout, r.stderr)
	// again: nothing stored
	r = run(t, f, opts{tty: true, env: map[string]string{"MALBOX_CONFIG": cfg, "MALBOX_API_KEY": fake.Key}}, "logout")
	if r.code != 0 || !strings.Contains(r.stdout, "not logged in") || !strings.Contains(r.stderr, "MALBOX_API_KEY still supplies a key") {
		t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if n := len(f.Seen("api", "DELETE", "/v1/auth/key")); n != 1 {
		t.Fatalf("%d revokes", n)
	}
}

func TestLogoutRevokedKeyStillClears(t *testing.T) {
	f := fake.New()
	defer f.Close()
	f.Revoked = true
	cfg := storedConfig(t, f)
	r := run(t, f, opts{env: map[string]string{"MALBOX_CONFIG": cfg}}, "logout")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil || out["logged_out"] != true || out["already_revoked"] != true {
		t.Fatalf("stdout %s (%v)", r.stdout, err)
	}
	if file, _ := config.Load(cfg); file.APIKey != "" || file.API != f.API.URL {
		t.Fatalf("config after logout %+v", file)
	}
	noLeak(t, f, r.stdout, r.stderr)
}

func TestLogoutUnreachableStillClears(t *testing.T) {
	f := fake.New()
	cfg := storedConfig(t, f)
	f.Close()
	r := run(t, f, opts{tty: true, env: map[string]string{"MALBOX_CONFIG": cfg}}, "logout")
	if r.code != 0 || !strings.Contains(r.stdout, "removed key mbx_0123456789ab…") || !strings.Contains(r.stderr, "couldn't revoke") {
		t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if file, _ := config.Load(cfg); file.APIKey != "" {
		t.Fatal("key still stored")
	}
	noLeak(t, f, r.stdout, r.stderr)
}
