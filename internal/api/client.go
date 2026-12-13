// SPDX-License-Identifier: Apache-2.0

// Package api is a client for the malbox sandbox's /v1 HTTP API.
//
// The API key is only ever attached to requests for the configured API
// origin. Presigned S3 URLs (uploads, artifact downloads) go out through a
// separate client that never carries it, and redirects are not followed
// automatically: a redirect to another origin is fetched without the key.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultBase is the public malbox instance.
const DefaultBase = "https://malbox.neels.dev"

// Client talks to one malbox backend.
type Client struct {
	base *url.URL
	key  string

	// HTTP carries API requests (with the key). It never follows redirects.
	HTTP *http.Client
	// Storage carries presigned S3 requests. It never carries the key.
	Storage *http.Client

	UserAgent string
	// Log, when set, gets one line per request and response: method, URL
	// without its query when it is presigned, status and timing. Never
	// headers or bodies.
	Log func(format string, args ...any)
	// MaxRetries bounds the retries of a rate-limited (429) or briefly
	// unavailable (502/503/504 on a read) request.
	MaxRetries int
	// MaxRetryWait caps a single Retry-After wait.
	MaxRetryWait time.Duration
	// Sleep waits between retries; tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error
}

// New makes a client for base (DefaultBase when empty) with an optional
// API key. A key is refused over plain HTTP to a non-loopback host.
func New(base, key string) (*Client, error) {
	if base == "" {
		base = DefaultBase
	}
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("API base %q is not an http(s) URL", base)
	}
	if u.User != nil {
		return nil, errors.New("API base must not carry credentials")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery, u.Fragment = "", ""
	if key != "" && u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("refusing to send the API key over plain HTTP to %s; use https", u.Host)
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{
		base:         u,
		key:          key,
		HTTP:         &http.Client{Timeout: 2 * time.Minute, CheckRedirect: noRedirect},
		Storage:      &http.Client{Timeout: 30 * time.Minute, CheckRedirect: noRedirect},
		UserAgent:    "malbox-cli",
		MaxRetries:   5,
		MaxRetryWait: 2 * time.Minute,
		Sleep:        sleepCtx,
	}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Base is the API origin.
func (c *Client) Base() string { return c.base.String() }

// HasKey reports whether requests are signed with an API key.
func (c *Client) HasKey() bool { return c.key != "" }

// KeyPrefix is the key's display prefix ("mbx_<12 hex>"), never the secret.
func (c *Client) KeyPrefix() string { return KeyPrefix(c.key) }

// KeyPrefix is a key's display prefix: "mbx_" and 12 hex characters.
func KeyPrefix(key string) string {
	const n = len("mbx_") + 12
	if len(key) < n || !strings.HasPrefix(key, "mbx_") {
		return ""
	}
	return key[:n]
}

// ValidKey reports whether key looks like a malbox API key
// (mbx_<12 hex>_<secret>).
func ValidKey(key string) bool {
	p := KeyPrefix(key)
	if p == "" || len(key) < len(p)+2 || key[len(p)] != '_' {
		return false
	}
	for _, c := range p[4:] {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// Redact replaces the client's key in s, for any text that might leave
// the process.
func (c *Client) Redact(s string) string { return Redact(s, c.key) }

// Redact replaces key (when non-empty) in s.
func Redact(s, key string) string {
	if key == "" {
		return s
	}
	return strings.ReplaceAll(s, key, KeyPrefix(key)+"_[redacted]")
}

// SameOrigin reports whether u is the API origin: scheme, host and port.
func (c *Client) SameOrigin(u *url.URL) bool {
	return strings.EqualFold(u.Scheme, c.base.Scheme) && strings.EqualFold(u.Host, c.base.Host)
}

// URL is the absolute URL of an API path with an optional query.
func (c *Client) URL(path string, q url.Values) string {
	u := *c.base
	u.Path = c.base.Path + path
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// WebURL is the job's page in the web UI.
func (c *Client) WebURL(jobID string) string { return c.URL("/jobs/"+url.PathEscape(jobID), nil) }

func (c *Client) logf(format string, args ...any) {
	if c.Log != nil {
		c.Log(format, args...)
	}
}

// logURL is u for the log: a presigned URL's query (its signature) is cut.
func logURL(u *url.URL) string {
	v := *u
	if v.RawQuery != "" && (v.Query().Has("X-Amz-Signature") || v.Query().Has("Signature") || v.Query().Has("X-Amz-Credential")) {
		v.RawQuery = "<presigned>"
	}
	v.User = nil
	return v.String()
}

// Request is one API call.
type Request struct {
	Method string
	Path   string
	Query  url.Values
	// Body is sent as JSON when non-nil.
	Body   any
	Header http.Header
	// Idempotent requests are also retried on 502/503/504 and network
	// errors. Every request is retried on a plain 429.
	Idempotent bool
	// Once requests are never retried, not even on a 429: sending them
	// twice does harm (a single-use code).
	Once bool
}

// Do sends an API request, retrying 429s (honouring Retry-After) and, for
// idempotent requests, transient failures. The caller closes the body of
// the response. Non-2xx/3xx responses become *Error.
func (c *Client) Do(ctx context.Context, r Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = json.Marshal(r.Body); err != nil {
			return nil, err
		}
	}
	u := c.URL(r.Path, r.Query)
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, r.Method, u, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		if body == nil {
			req.Body, req.ContentLength = http.NoBody, 0
		} else {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, vs := range r.Header {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.UserAgent)
		if c.key != "" && c.SameOrigin(req.URL) {
			req.Header.Set("Authorization", "Bearer "+c.key)
		}
		start := time.Now()
		c.logf("-> %s %s", r.Method, logURL(req.URL))
		resp, err := c.HTTP.Do(req)
		if err != nil {
			err = c.scrub(err)
			c.logf("<- %s %s: %v", r.Method, r.Path, err)
			if r.Idempotent && !r.Once && attempt < c.MaxRetries && ctx.Err() == nil {
				if werr := c.Sleep(ctx, backoff(attempt)); werr != nil {
					return nil, werr
				}
				continue
			}
			return nil, err
		}
		c.logf("<- %d %s %s (%s)", resp.StatusCode, r.Method, r.Path, time.Since(start).Round(time.Millisecond))
		if resp.StatusCode < 400 {
			return resp, nil
		}
		apiErr := readError(resp, r.Method, r.Path)
		retry := false
		var wait time.Duration
		switch {
		case resp.StatusCode == http.StatusTooManyRequests && apiErr.Code == "api_key_cap":
			return nil, &CapError{Err: apiErr}
		case resp.StatusCode == http.StatusTooManyRequests:
			retry, wait = true, apiErr.RetryAfter
		case r.Idempotent && (resp.StatusCode == 502 || resp.StatusCode == 503 || resp.StatusCode == 504):
			retry = true
		}
		if !retry || r.Once || attempt >= c.MaxRetries {
			return nil, apiErr
		}
		if wait <= 0 {
			wait = backoff(attempt)
		}
		if c.MaxRetryWait > 0 && wait > c.MaxRetryWait {
			wait = c.MaxRetryWait
		}
		c.logf("   %d from %s; retrying in %s", resp.StatusCode, r.Path, wait)
		if err := c.Sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// backoff is 1s, 2s, 4s, … capped at 30s.
func backoff(attempt int) time.Duration {
	return time.Duration(math.Min(30, math.Pow(2, float64(attempt)))) * time.Second
}

// scrub removes the key from an error's text (url.Error carries the URL,
// which never holds the key, but this is cheap insurance).
func (c *Client) scrub(err error) error {
	if err == nil || c.key == "" || !strings.Contains(err.Error(), c.key) {
		return err
	}
	return errors.New(c.Redact(err.Error()))
}

// JSON does a request and decodes a JSON response into out (when non-nil).
func (c *Client) JSON(ctx context.Context, r Request, out any) error {
	resp, err := c.Do(ctx, r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return &Error{Status: resp.StatusCode, Method: r.Method, Path: r.Path, Message: "unexpected redirect"}
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<20)).Decode(out); err != nil {
		return fmt.Errorf("%s %s: decoding response: %w", r.Method, r.Path, err)
	}
	return nil
}

// get is a GET decoded into out.
func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	return c.JSON(ctx, Request{Method: http.MethodGet, Path: path, Query: q, Idempotent: true}, out)
}

// Error is a non-2xx API answer.
type Error struct {
	Status  int
	Method  string
	Path    string
	Message string
	// Code is the body's machine-readable "code" (e.g. sample_exists).
	Code       string
	RetryAfter time.Duration
	// Body is the raw JSON body when it parsed as an object.
	Body json.RawMessage
}

func (e *Error) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("%s %s: %d %s", e.Method, e.Path, e.Status, msg)
}

// CapError is the per-API-key daily submission cap: retrying won't help.
type CapError struct{ Err *Error }

func (e *CapError) Error() string {
	var b struct {
		Cap    int    `json:"cap"`
		Used   int    `json:"used"`
		Period string `json:"period"`
	}
	_ = json.Unmarshal(e.Err.Body, &b)
	if b.Cap > 0 {
		return fmt.Sprintf("the API key's daily submission cap is reached (%d of %d in %s); try again later", b.Used, b.Cap, b.Period)
	}
	return "the API key's daily submission cap is reached; try again later"
}

func (e *CapError) Unwrap() error { return e.Err }

func readError(resp *http.Response, method, path string) *Error {
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	e := &Error{Status: resp.StatusCode, Method: method, Path: path}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(ra)); err == nil && n >= 0 {
			e.RetryAfter = time.Duration(n) * time.Second
		} else if t, err := http.ParseTime(ra); err == nil {
			e.RetryAfter = time.Until(t)
		}
	}
	var b struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if json.Unmarshal(raw, &b) == nil && (b.Error != "" || b.Code != "") {
		e.Message, e.Code, e.Body = b.Error, b.Code, raw
		return e
	}
	msg := strings.TrimSpace(string(raw))
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	if strings.HasPrefix(msg, "<") { // an HTML error page
		msg = ""
	}
	e.Message = msg
	return e
}

// IsStatus reports whether err is an API error with that status.
func IsStatus(err error, status int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status
}
