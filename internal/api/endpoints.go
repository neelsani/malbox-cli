// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Config is GET /v1/config.
func (c *Client) Config(ctx context.Context) (*ServerConfig, json.RawMessage, error) {
	var raw json.RawMessage
	if err := c.get(ctx, "/v1/config", nil, &raw); err != nil {
		return nil, nil, err
	}
	var cfg ServerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, nil, err
	}
	return &cfg, raw, nil
}

// Me is GET /v1/auth/me: who the key signs in as.
func (c *Client) Me(ctx context.Context) (*Me, error) {
	var me Me
	return &me, c.get(ctx, "/v1/auth/me", nil, &me)
}

// Nodes is GET /v1/nodes: the nodes with a fresh heartbeat.
func (c *Client) Nodes(ctx context.Context) ([]Node, error) {
	var out struct {
		Nodes []Node `json:"nodes"`
	}
	return out.Nodes, c.get(ctx, "/v1/nodes", nil, &out)
}

// Job is GET /v1/jobs/{id}.
func (c *Client) Job(ctx context.Context, id string) (*Job, error) {
	var j Job
	return &j, c.get(ctx, "/v1/jobs/"+url.PathEscape(id), nil, &j)
}

// JobFilter is GET /v1/jobs's query.
type JobFilter struct {
	SHA      string
	Filename string
	Label    string
	Verdict  string
	State    string
	From, To time.Time
	After    string
	Limit    int
	Mine     bool
}

func (f JobFilter) query() url.Values {
	q := url.Values{}
	set := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	set("sha", strings.ToLower(f.SHA))
	set("filename", f.Filename)
	set("label", f.Label)
	set("verdict", f.Verdict)
	set("state", f.State)
	set("after", f.After)
	if !f.From.IsZero() {
		q.Set("from", f.From.UTC().Format(time.RFC3339))
	}
	if !f.To.IsZero() {
		q.Set("to", f.To.UTC().Format(time.RFC3339))
	}
	if f.Limit > 0 {
		q.Set("limit", strconv.Itoa(f.Limit))
	}
	if f.Mine {
		q.Set("mine", "1")
	}
	return q
}

// Jobs is GET /v1/jobs: newest first, at most 500 per page (keyset
// pagination with After = the last id of the previous page).
func (c *Client) Jobs(ctx context.Context, f JobFilter) ([]Job, error) {
	var out struct {
		Jobs []Job `json:"jobs"`
	}
	return out.Jobs, c.get(ctx, "/v1/jobs", f.query(), &out)
}

// Events is one page of GET /v1/jobs/{id}/events (limit 0: the server's
// default, 2000; at most 5000).
func (c *Client) Events(ctx context.Context, id string, since int64, limit int) (*EventsPage, error) {
	q := url.Values{"since": {strconv.FormatInt(since, 10)}}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var p EventsPage
	return &p, c.get(ctx, "/v1/jobs/"+url.PathEscape(id)+"/events", q, &p)
}

// AllEvents reads every event recorded so far.
func (c *Client) AllEvents(ctx context.Context, id string) ([]EventRow, bool, error) {
	var all []EventRow
	since := int64(0)
	for {
		p, err := c.Events(ctx, id, since, 5000)
		if err != nil {
			return nil, false, err
		}
		all = append(all, p.Events...)
		if len(p.Events) == 0 || p.NextOffset <= since {
			return all, p.IsTerminal, nil
		}
		since = p.NextOffset
	}
}

// Follow polls the events feed from since, calling fn for each row, until
// the job is terminal and the feed is drained (the web UI's loop: a page
// with rows is followed at once, an empty one after interval).
func (c *Client) Follow(ctx context.Context, id string, since int64, interval time.Duration, fn func(EventRow) error) error {
	for {
		p, err := c.Events(ctx, id, since, 0)
		if err != nil {
			return err
		}
		for _, e := range p.Events {
			if err := fn(e); err != nil {
				return err
			}
		}
		if p.NextOffset > since {
			since = p.NextOffset
		}
		if len(p.Events) > 0 {
			continue
		}
		if p.IsTerminal {
			return nil
		}
		if err := c.Sleep(ctx, interval); err != nil {
			return err
		}
	}
}

// Artifacts is GET /v1/jobs/{id}/artifacts.
func (c *Client) Artifacts(ctx context.Context, id string) ([]Artifact, error) {
	var out struct {
		Artifacts []Artifact `json:"artifacts"`
	}
	return out.Artifacts, c.get(ctx, "/v1/jobs/"+url.PathEscape(id)+"/artifacts", nil, &out)
}

// SampleExists is HEAD /v1/samples/{sha}: whether the sample's bytes are
// already stored (and their size).
func (c *Client) SampleExists(ctx context.Context, sha string) (bool, int64, error) {
	resp, err := c.Do(ctx, Request{Method: http.MethodHead, Path: "/v1/samples/" + url.PathEscape(sha), Idempotent: true})
	if IsStatus(err, http.StatusNotFound) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	resp.Body.Close()
	n, _ := strconv.ParseInt(resp.Header.Get("X-Sample-Size"), 10, 64)
	return true, n, nil
}

// Intel is GET /v1/samples/{sha}/intel (404 when the server has no intel
// providers).
func (c *Client) Intel(ctx context.Context, sha string) (*Intel, error) {
	var out Intel
	return &out, c.get(ctx, "/v1/samples/"+url.PathEscape(strings.ToLower(sha))+"/intel", nil, &out)
}

// OpenArtifact downloads an artifact: GET /v1/jobs/{id}/artifacts/{sha}
// answers 302 to a presigned storage URL, which is fetched without the API
// key. The caller closes the body.
func (c *Client) OpenArtifact(ctx context.Context, id, sha string) (io.ReadCloser, int64, error) {
	path := "/v1/jobs/" + url.PathEscape(id) + "/artifacts/" + url.PathEscape(sha)
	resp, err := c.Do(ctx, Request{Method: http.MethodGet, Path: path, Idempotent: true})
	if err != nil {
		return nil, 0, err
	}
	for hops := 0; resp.StatusCode >= 300 && resp.StatusCode < 400; hops++ {
		loc, lerr := resp.Location()
		resp.Body.Close()
		if lerr != nil || hops >= 5 {
			return nil, 0, fmt.Errorf("GET %s: bad redirect", path)
		}
		if c.base.Scheme == "https" && loc.Scheme != "https" {
			return nil, 0, fmt.Errorf("GET %s: refusing a redirect to non-https %s", path, loc.Host)
		}
		resp, err = c.storageGet(ctx, loc)
		if err != nil {
			return nil, 0, err
		}
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, 0, fmt.Errorf("GET %s: unexpected status %d", path, resp.StatusCode)
	}
	return resp.Body, resp.ContentLength, nil
}

// storageGet fetches a presigned URL: never with the API key, whatever
// its host.
func (c *Client) storageGet(ctx context.Context, u *url.URL) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		resp, err := c.storageGetOnce(ctx, u)
		var e *Error
		transient := err != nil && ctx.Err() == nil && (!errors.As(err, &e) || e.Status >= 500)
		if !transient || attempt >= min(c.MaxRetries, 3) {
			return resp, err
		}
		c.logf("   storage: %v; retrying", err)
		if werr := c.Sleep(ctx, backoff(attempt)); werr != nil {
			return nil, werr
		}
	}
}

func (c *Client) storageGetOnce(ctx context.Context, u *url.URL) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	c.logf("-> GET %s", logURL(u))
	resp, err := c.Storage.Do(req)
	if err != nil {
		return nil, c.scrub(err)
	}
	c.logf("<- %d GET %s", resp.StatusCode, u.Host)
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, &Error{Status: resp.StatusCode, Method: "GET", Path: "storage " + u.Host, Message: storageMessage(b)}
	}
	return resp, nil
}

// storageMessage is S3's XML error's <Message>, or the text.
func storageMessage(b []byte) string {
	s := string(b)
	if i := strings.Index(s, "<Message>"); i >= 0 {
		s = s[i+len("<Message>"):]
		if j := strings.Index(s, "</Message>"); j >= 0 {
			return s[:j]
		}
	}
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "<") {
		return ""
	}
	return s
}

// ArtifactJSON downloads a JSON artifact (behavior-report, config-report)
// into out.
func (c *Client) ArtifactJSON(ctx context.Context, id, sha string, out any) error {
	body, _, err := c.OpenArtifact(ctx, id, sha)
	if err != nil {
		return err
	}
	defer body.Close()
	if err := json.NewDecoder(io.LimitReader(body, 256<<20)).Decode(out); err != nil {
		return fmt.Errorf("artifact %s: %w", short(sha), err)
	}
	return nil
}

// FindArtifact is the job's newest artifact of a kind, nil when none.
func FindArtifact(arts []Artifact, kind string) *Artifact {
	for i := len(arts) - 1; i >= 0; i-- {
		if arts[i].Kind == kind {
			return &arts[i]
		}
	}
	return nil
}

// ErrNoReport is BehaviorReport's answer before the report exists.
var ErrNoReport = errors.New("no behavior report yet")

// BehaviorReport downloads the job's behavior-report.json, raw and
// decoded.
func (c *Client) BehaviorReport(ctx context.Context, id string, arts []Artifact) (*BehaviorReport, json.RawMessage, error) {
	a := FindArtifact(arts, "behavior-report")
	if a == nil {
		return nil, nil, ErrNoReport
	}
	var raw json.RawMessage
	if err := c.ArtifactJSON(ctx, id, a.SHA256, &raw); err != nil {
		return nil, nil, err
	}
	var br BehaviorReport
	if err := json.Unmarshal(raw, &br); err != nil {
		return nil, nil, err
	}
	return &br, raw, nil
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
