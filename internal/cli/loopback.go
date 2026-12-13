// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
	"git.neels.dev/neelsani/malbox-cli/internal/report"
)

// defaultLoopbackTimeout is how long login waits for the browser to come
// back before it falls back to the device flow.
const defaultLoopbackTimeout = 2 * time.Minute

// loopbackFallback is a browser sign-in that couldn't start or got no
// answer: login goes on with the device flow.
type loopbackFallback struct {
	reason string
	// reopen: the device flow may open the browser itself
	reopen bool
}

func (e *loopbackFallback) Error() string { return e.reason }

// pkce is a sign-in's secrets: the PKCE verifier (RFC 7636), its S256
// challenge and the state that ties the callback to this login.
type pkce struct {
	verifier, challenge, state string
}

func newPKCE() (pkce, error) {
	var v, st [32]byte
	if _, err := rand.Read(v[:]); err != nil {
		return pkce{}, err
	}
	if _, err := rand.Read(st[:]); err != nil {
		return pkce{}, err
	}
	verifier := base64.RawURLEncoding.EncodeToString(v[:])
	sum := sha256.Sum256([]byte(verifier))
	return pkce{
		verifier:  verifier,
		challenge: base64.RawURLEncoding.EncodeToString(sum[:]),
		state:     base64.RawURLEncoding.EncodeToString(st[:]),
	}, nil
}

// callbackResult is what the browser brought back.
type callbackResult struct {
	grant *api.DeviceGrant
	err   error
}

// loopbackLogin signs in with a redirect to a local listener (OAuth
// authorization code with PKCE, RFC 8252 §7.3): it opens the web UI's
// authorize page, waits for the browser to come back to
// http://127.0.0.1:<port>/callback, exchanges the code once and saves the
// key with save before telling the browser. A *loopbackFallback means the
// device flow should take over.
func (a *app) loopbackLogin(ctx context.Context, c *api.Client, host string, save func(*api.DeviceGrant) error) (*api.DeviceGrant, error) {
	listen := a.env.Listen
	if listen == nil {
		listen = net.Listen
	}
	ln, err := listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, &loopbackFallback{reason: fmt.Sprintf("Couldn't listen on 127.0.0.1 for the browser (%v)", err), reopen: true}
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		ln.Close()
		return nil, &loopbackFallback{reason: fmt.Sprintf("Couldn't listen on 127.0.0.1 for the browser (%v)", err), reopen: true}
	}
	redirect := "http://127.0.0.1:" + port + "/callback"
	p, err := newPKCE()
	if err != nil {
		ln.Close()
		return nil, err
	}
	authURL := c.URL("/device/authorize", url.Values{
		"response_type":         {"code"},
		"client_name":           {"malbox-cli"},
		"hostname":              {host},
		"redirect_uri":          {redirect},
		"code_challenge":        {p.challenge},
		"code_challenge_method": {"S256"},
		"state":                 {p.state},
	})
	if !openable(c, authURL) {
		ln.Close()
		return nil, &loopbackFallback{reason: "The sign-in page isn't on the API's origin", reopen: true}
	}

	// claim: a callback with the right state (byCallback), or login giving
	// up on the browser (byLogin), got here first; whichever did decides,
	// so the code is exchanged at most once
	const (
		byCallback int32 = 1 + iota
		byLogin
	)
	var claim atomic.Int32
	answered := make(chan struct{}) // the claiming callback's page went out
	results := make(chan callbackResult, 1)
	saved := make(chan error, 1)
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/callback" {
				http.NotFound(w, r)
				return
			}
			q := r.URL.Query()
			if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(p.state)) != 1 {
				callbackPage(w, http.StatusBadRequest, "state mismatch",
					"This answer doesn't belong to the sign-in malbox started (state mismatch); it was ignored.")
				return
			}
			code, oauthErr := q.Get("code"), q.Get("error")
			if code == "" && oauthErr == "" {
				callbackPage(w, http.StatusBadRequest, "No code", "The answer holds no authorization code; it was ignored.")
				return
			}
			if !claim.CompareAndSwap(0, byCallback) {
				callbackPage(w, http.StatusConflict, "Already handled",
					"malbox isn't waiting for this sign-in anymore; see the terminal.")
				return
			}
			defer close(answered)
			var res callbackResult
			switch {
			case oauthErr == "access_denied":
				res.err = errors.New("the sign-in was denied in the browser; nothing was saved")
			case oauthErr != "":
				res.err = fmt.Errorf("the browser sign-in failed (%s); nothing was saved", report.Safe(oauthErr))
			default:
				res.grant, res.err = c.ExchangeAuthorizationCode(ctx, code, p.verifier, redirect)
				var ge *api.GrantError
				if errors.As(res.err, &ge) {
					msg := ge.Code
					if ge.Description != "" {
						msg += ": " + report.Safe(ge.Description)
					}
					res.err = fmt.Errorf("the server refused the sign-in (%s); nothing was saved. Run 'malbox login' again", msg)
				}
			}
			results <- res
			if res.err != nil {
				if oauthErr == "access_denied" {
					callbackPage(w, http.StatusOK, "Sign-in denied", "The sign-in was denied; nothing was saved. You can close this tab.")
				} else {
					callbackPage(w, http.StatusOK, "Sign-in failed", "malbox couldn't finish the sign-in; see the terminal. You can close this tab.")
				}
				return
			}
			var serr error
			select {
			case serr = <-saved:
			case <-ctx.Done():
				serr = ctx.Err()
			}
			if serr != nil {
				callbackPage(w, http.StatusOK, "Sign-in failed", "The server signed you in, but malbox couldn't save the key; see the terminal. You can close this tab.")
				return
			}
			callbackPage(w, http.StatusOK, "Signed in", "Signed in to malbox as "+report.Safe(res.grant.User.GithubLogin)+". You can close this tab.")
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		// let the browser get its last page, then stop listening at once
		// (Shutdown would wait on a browser's idle preconnections)
		if claim.Load() == byCallback {
			select {
			case <-answered:
			case <-time.After(5 * time.Second):
			}
		}
		_ = srv.Close()
	}()

	timeout := a.env.LoopbackTimeout
	if timeout <= 0 {
		timeout = defaultLoopbackTimeout
	}
	a.errf("Signing in with your browser; it comes back to this computer on 127.0.0.1:%s.", port)
	a.errf("Waiting for you to approve this sign-in in the browser…")
	if err := a.env.OpenBrowser(authURL); err != nil && claim.CompareAndSwap(0, byLogin) {
		return nil, &loopbackFallback{reason: fmt.Sprintf("Couldn't open a browser (%v)", err)}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var res callbackResult
	select {
	case res = <-results:
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting for the browser: %w", ctx.Err())
	case <-timer.C:
		if claim.CompareAndSwap(0, byLogin) {
			return nil, &loopbackFallback{reason: fmt.Sprintf("No answer from the browser in %s", timeout)}
		}
		// a callback beat the timeout: its answer is on the way
		select {
		case res = <-results:
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for the browser: %w", ctx.Err())
		}
	}
	if res.err != nil {
		return nil, res.err
	}
	err = save(res.grant)
	saved <- err
	if err != nil {
		return nil, err
	}
	return res.grant, nil
}

// callbackPage answers the browser with a small page that holds neither
// the code nor the key.
func callbackPage(w http.ResponseWriter, status int, title, msg string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'")
	body := fmt.Sprintf("<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>%s</title></head>\n<body><p>%s</p></body></html>\n",
		html.EscapeString(title), html.EscapeString(msg))
	// a complete response on the wire before the server closes
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
	_ = http.NewResponseController(w).Flush()
}
