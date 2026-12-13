// SPDX-License-Identifier: Apache-2.0

// Package fake is an in-memory malbox backend and S3 store for tests. It
// mimics the real server's routes, auth (Bearer mbx_ keys skip Turnstile;
// anonymous submissions need a Turnstile token), rate-limit and daily-cap
// answers, and response shapes (malbox backend/internal/api).
package fake

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Key is the fake's valid API key.
const Key = "mbx_0123456789ab_c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA"

// Request is one request either server saw.
type Request struct {
	Server string // "api" or "s3"
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   []byte
}

// Job is a fake job; polls counts GETs, which advance its state.
type Job struct {
	Doc   map[string]any
	polls int
	// CompleteAfter: GETs until the job completes (0: on the first).
	CompleteAfter int
	// FinalState is "completed" unless set.
	FinalState string
	// FinalVerdict lands on completion.
	FinalVerdict map[string]any
}

// Server is the fake backend plus its storage.
type Server struct {
	API *httptest.Server
	S3  *httptest.Server

	mu       sync.Mutex
	Requests []Request
	Jobs     map[string]*Job
	order    []string
	Objects  map[string][]byte // S3 key -> bytes
	parts    map[string]map[int][]byte
	Events   map[string][]map[string]any
	Arts     map[string][]map[string]any

	// Fail429 answers this many presign/finalize requests 429 (Retry-After 1).
	Fail429 int
	// CapReached answers keyed submissions 429 api_key_cap.
	CapReached bool
	// HideFromHead: samples the existence check misses although stored
	// (they landed between HEAD and presign), so presign answers 409.
	HideFromHead map[string]bool
	// OnNewJob tunes each job a submission creates.
	OnNewJob func(*Job)
	// S3Fail answers this many storage GETs 530 (a tunnel hiccup).
	S3Fail int
	// PartSize of multipart uploads.
	PartSize int64
	nextID   int

	// Device sign-in (POST /v1/device/code, /v1/device/token).
	//
	// DeviceAnswers scripts the token polls: "pending", "slow_down",
	// "approve", "deny" or "expired", in order; the last one repeats, and
	// an empty script approves at once. An approved code's key (Key) is
	// delivered once: later polls get expired_token.
	DeviceAnswers []string
	// DeviceExpiresIn and DeviceInterval are the code's expires_in and
	// interval in seconds (default 600 and 5).
	DeviceExpiresIn, DeviceInterval int
	// DeviceSlowDownInterval is the "interval" a slow_down answer carries:
	// 0 sends the code's grown interval (5s more each time), -1 none.
	DeviceSlowDownInterval int
	// DeviceVerificationComplete replaces verification_uri_complete.
	DeviceVerificationComplete string
	// DevicePolls is when each token poll arrived.
	DevicePolls []time.Time
	devices     map[string]*device

	// Loopback sign-in (POST /v1/device/authorize/token). Tests play the
	// browser: IssueAuthCode stands for the web UI's approval.
	//
	// AuthCodeTTL is how long an issued code lives (default 90s).
	AuthCodeTTL time.Duration
	authCodes   map[string]*authCode

	// Revoked: DELETE /v1/auth/key revoked Key; it is refused from then on.
	Revoked bool
}

type device struct {
	issued    time.Time
	interval  int
	polls     int
	delivered bool
}

type authCode struct {
	challenge, redirectURI string
	issued                 time.Time
	used, delivered        bool
}

// UserCode is the fake's device sign-in code.
const UserCode = "ABCD-EFGH"

// New starts a fake.
func New() *Server {
	s := &Server{
		Jobs: map[string]*Job{}, Objects: map[string][]byte{}, parts: map[string]map[int][]byte{},
		Events: map[string][]map[string]any{}, Arts: map[string][]map[string]any{}, PartSize: 5 << 20,
		HideFromHead: map[string]bool{}, devices: map[string]*device{}, authCodes: map[string]*authCode{},
	}
	s.API = httptest.NewServer(http.HandlerFunc(s.serveAPI))
	s.S3 = httptest.NewServer(http.HandlerFunc(s.serveS3))
	return s
}

// Close stops both servers.
func (s *Server) Close() { s.API.Close(); s.S3.Close() }

// Seen returns the recorded requests matching server and method+path prefix.
func (s *Server) Seen(server, method, pathPrefix string) []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Request
	for _, r := range s.Requests {
		if r.Server == server && (method == "" || r.Method == method) && strings.HasPrefix(r.Path, pathPrefix) {
			out = append(out, r)
		}
	}
	return out
}

// All is every recorded request.
func (s *Server) All() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.Requests...)
}

// AddJob stores a job document and returns it.
func (s *Server) AddJob(doc map[string]any) *Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := &Job{Doc: doc}
	id := doc["id"].(string)
	s.Jobs[id] = j
	s.order = append([]string{id}, s.order...)
	return j
}

// AddArtifact stores an artifact's bytes for a job.
func (s *Server) AddArtifact(jobID, kind, name string, data []byte) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	sum := sha256.Sum256(data)
	h := hex.EncodeToString(sum[:])
	key := "jobs/" + jobID + "/artifacts/" + h
	s.Objects[key] = data
	s.Arts[jobID] = append(s.Arts[jobID], map[string]any{"name": h[:12], "kind": kind, "sha256": h, "size": len(data), "s3_key": key})
	s.Events[jobID] = append(s.Events[jobID], map[string]any{"kind": "artifact_ready", "payload": map[string]any{"kind": kind, "name": name, "sha256": h, "size": len(data)}})
	return h
}

// AddEvent appends a raw events-feed row (kind, payload).
func (s *Server) AddEvent(jobID, kind string, payload map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Events[jobID] = append(s.Events[jobID], map[string]any{"kind": kind, "payload": payload})
}

// StoreSample puts a sample's bytes in storage.
func (s *Server) StoreSample(data []byte) string {
	sum := sha256.Sum256(data)
	h := hex.EncodeToString(sum[:])
	s.mu.Lock()
	s.Objects["samples/"+h] = data
	s.mu.Unlock()
	return h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func (s *Server) record(server string, r *http.Request) []byte {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.Requests = append(s.Requests, Request{Server: server, Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Header: r.Header.Clone(), Body: body})
	s.mu.Unlock()
	return body
}

func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request) {
	body := s.record("api", r)
	user := false
	if h := r.Header.Get("Authorization"); h != "" {
		tok := strings.TrimPrefix(h, "Bearer ")
		if strings.HasPrefix(tok, "mbx_") {
			s.mu.Lock()
			revoked := s.Revoked
			s.mu.Unlock()
			if tok != Key || revoked {
				w.Header().Set("WWW-Authenticate", `Bearer realm="malbox", error="invalid_token"`)
				writeErr(w, 401, "invalid or revoked API key")
				return
			}
			user = true
		}
	}
	p := r.URL.Path
	submission := r.Method == "POST" && (p == "/v1/jobs" || strings.HasPrefix(p, "/v1/jobs/finalize"))
	limited := r.Method == "POST" && (submission || strings.HasPrefix(p, "/v1/jobs/presign"))
	s.mu.Lock()
	if limited && s.Fail429 > 0 {
		s.Fail429--
		s.mu.Unlock()
		w.Header().Set("Retry-After", "1")
		writeErr(w, 429, "too many presign requests; retry later")
		return
	}
	capped := s.CapReached
	s.mu.Unlock()
	if submission && user && capped {
		w.Header().Set("Retry-After", "3600")
		writeJSON(w, 429, map[string]any{"error": "API key daily submission cap reached", "code": "api_key_cap", "cap": 200, "used": 200, "period": "24h"})
		return
	}
	turnstileOK := user || r.Header.Get("Cf-Turnstile-Token") != ""
	parts := strings.Split(strings.Trim(p, "/"), "/")
	switch {
	case r.Method == "GET" && p == "/v1/config":
		writeJSON(w, 200, map[string]any{
			"auth":      map[string]any{"enabled": true, "required": false, "login_url": "/v1/auth/oidc/login", "login_with": "id.example"},
			"turnstile": map[string]any{"enabled": true, "sitekey": "0x4AAA"},
			"intel":     map[string]any{"enabled": true, "providers": []string{"virustotal"}},
			"api_keys":  map[string]any{"enabled": true},
		})
	case r.Method == "GET" && p == "/v1/auth/me":
		if !user {
			writeJSON(w, 200, map[string]any{"authenticated": false})
			return
		}
		writeJSON(w, 200, map[string]any{"authenticated": true, "user": map[string]any{"id": 7, "github_login": "analyst", "name": "An Analyst"}})
	case r.Method == "POST" && p == "/v1/device/code":
		s.deviceCode(w, body)
	case r.Method == "POST" && p == "/v1/device/token":
		s.deviceToken(w, body)
	case r.Method == "POST" && p == "/v1/device/authorize/token":
		s.authorizeToken(w, body)
	case r.Method == "DELETE" && p == "/v1/auth/key":
		if !user {
			writeErr(w, 401, "sign in with the API key to revoke")
			return
		}
		s.mu.Lock()
		s.Revoked = true
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"key": map[string]any{"id": 3, "prefix": Key[:len("mbx_")+12], "revoked_at": time.Now().UTC()}})
	case r.Method == "GET" && p == "/v1/nodes":
		writeJSON(w, 200, map[string]any{"nodes": []map[string]any{{"id": "n1", "address": "", "profiles": []string{"windows-10-22h2", "windows-11-23h2"}, "free_slots": 1, "max_slots": 2, "region": "home", "last_heartbeat": time.Now(), "first_seen": time.Now()}}})
	case p == "/v1/jobs/presign" || p == "/v1/jobs/presign-multipart":
		s.presign(w, body, turnstileOK, p == "/v1/jobs/presign-multipart")
	case p == "/v1/jobs/finalize" || p == "/v1/jobs/finalize-multipart":
		s.finalize(w, r, body, turnstileOK, p == "/v1/jobs/finalize-multipart")
	case p == "/v1/jobs/complete-multipart":
		var req struct {
			SHA256   string `json:"sha256"`
			UploadID string `json:"upload_id"`
			Parts    []struct {
				PartNumber int    `json:"part_number"`
				ETag       string `json:"etag"`
			} `json:"parts"`
		}
		_ = json.Unmarshal(body, &req)
		if !s.assemble(req.SHA256, req.UploadID, len(req.Parts)) {
			writeErr(w, 400, "bad parts")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "size": len(s.object("samples/" + req.SHA256))})
	case p == "/v1/jobs/abort-multipart":
		w.WriteHeader(204)
	case p == "/v1/jobs/finalize-archive":
		if !user {
			writeErr(w, 401, "archive expansion requires an authenticated session")
			return
		}
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		sha, _ := req["sha256"].(string)
		if s.object("samples/"+sha) == nil {
			writeErr(w, 400, "object missing")
			return
		}
		a := s.newJob(map[string]any{"kind": "file", "filename": "a.exe", "sample_sha": strings.Repeat("a", 64)})
		writeJSON(w, 202, map[string]any{"extracted": 2, "jobs": []map[string]any{{"id": a["id"], "filename": "a.exe", "sha256": strings.Repeat("a", 64)}}, "dropped": []map[string]any{{"name": "readme.txt", "reason": "not a Windows runnable (ELF / Mach-O / non-script data)"}}})
	case len(parts) == 3 && parts[1] == "samples" && (r.Method == "HEAD" || r.Method == "GET"):
		s.mu.Lock()
		hidden := s.HideFromHead[parts[2]]
		s.mu.Unlock()
		if b := s.object("samples/" + parts[2]); b != nil && !hidden {
			w.Header().Set("X-Sample-Size", strconv.Itoa(len(b)))
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(404)
	case len(parts) == 4 && parts[1] == "samples" && parts[3] == "intel":
		writeJSON(w, 200, map[string]any{"sha256": parts[2], "fetched_at": time.Now(), "providers": []map[string]any{{"provider": "virustotal", "status": "ok", "verdict": "malicious", "score": 60, "family": "agenttesla", "web_url": "https://www.virustotal.com/gui/file/" + parts[2]}}})
	case r.Method == "POST" && p == "/v1/jobs":
		if !turnstileOK {
			writeJSON(w, 403, map[string]any{"error": "turnstile verification failed", "error_codes": []string{"missing-input-response"}})
			return
		}
		var spec map[string]any
		_ = json.Unmarshal(body, &spec)
		writeJSON(w, 201, s.newJob(spec))
	case r.Method == "GET" && p == "/v1/jobs":
		s.listJobs(w, r, user)
	case r.Method == "GET" && len(parts) == 3 && parts[1] == "jobs":
		s.getJob(w, parts[2])
	case r.Method == "GET" && len(parts) == 4 && parts[3] == "events":
		s.events(w, r, parts[2])
	case r.Method == "GET" && len(parts) == 4 && parts[3] == "artifacts":
		s.mu.Lock()
		arts := s.Arts[parts[2]]
		s.mu.Unlock()
		if arts == nil {
			arts = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"artifacts": arts})
	case r.Method == "GET" && len(parts) == 5 && parts[3] == "artifacts":
		s.mu.Lock()
		var key string
		for _, a := range s.Arts[parts[2]] {
			if a["sha256"] == parts[4] {
				key = a["s3_key"].(string)
			}
		}
		s.mu.Unlock()
		if key == "" {
			writeErr(w, 404, "no such artifact")
			return
		}
		http.Redirect(w, r, s.S3.URL+"/malbox/"+key+"?X-Amz-Signature=deadbeef&X-Amz-Credential=AKIA", http.StatusFound)
	default:
		writeErr(w, 404, "no route "+r.Method+" "+p)
	}
}

func (s *Server) deviceCode(w http.ResponseWriter, body []byte) {
	var req struct {
		ClientName string `json:"client_name"`
		Hostname   string `json:"hostname"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.ClientName == "" {
		writeErr(w, 400, "client_name is required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, iv := s.DeviceExpiresIn, s.DeviceInterval
	if exp == 0 {
		exp = 600
	}
	if iv == 0 {
		iv = 5
	}
	s.nextID++
	code := fmt.Sprintf("dc-%d", s.nextID)
	s.devices[code] = &device{issued: time.Now(), interval: iv}
	complete := s.API.URL + "/device?code=" + UserCode
	if s.DeviceVerificationComplete != "" {
		complete = s.DeviceVerificationComplete
	}
	writeJSON(w, 200, map[string]any{
		"device_code": code, "user_code": UserCode,
		"verification_uri": s.API.URL + "/device", "verification_uri_complete": complete,
		"expires_in": exp, "interval": iv,
	})
}

func (s *Server) deviceToken(w http.ResponseWriter, body []byte) {
	var req struct {
		DeviceCode string `json:"device_code"`
	}
	_ = json.Unmarshal(body, &req)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.DevicePolls = append(s.DevicePolls, time.Now())
	oauthErr := func(code, desc string, extra map[string]any) {
		b := map[string]any{"error": code, "code": code, "error_description": desc}
		for k, v := range extra {
			b[k] = v
		}
		writeJSON(w, 400, b)
	}
	d := s.devices[req.DeviceCode]
	if d == nil {
		oauthErr("invalid_grant", "unknown device code", nil)
		return
	}
	exp := s.DeviceExpiresIn
	if exp == 0 {
		exp = 600
	}
	if d.delivered || time.Since(d.issued) > time.Duration(exp)*time.Second {
		oauthErr("expired_token", "the code expired or was already used", nil)
		return
	}
	answer := "approve"
	if n := len(s.DeviceAnswers); n > 0 {
		answer = s.DeviceAnswers[min(d.polls, n-1)]
	}
	d.polls++
	switch answer {
	case "pending":
		oauthErr("authorization_pending", "waiting for the user", nil)
	case "slow_down":
		d.interval += 5
		extra := map[string]any{"interval": d.interval}
		switch {
		case s.DeviceSlowDownInterval < 0:
			extra = nil
		case s.DeviceSlowDownInterval > 0:
			extra["interval"] = s.DeviceSlowDownInterval
		}
		oauthErr("slow_down", "polling too fast", extra)
	case "deny":
		oauthErr("access_denied", "the user denied the request", nil)
	case "expired":
		oauthErr("expired_token", "the code expired or was already used", nil)
	default:
		d.delivered = true
		writeJSON(w, 200, map[string]any{
			"api_key": Key, "key_prefix": Key[:len("mbx_")+12],
			"user": map[string]any{"id": 7, "github_login": "analyst", "name": "An Analyst"},
		})
	}
}

// IssueAuthCode is the web UI approving a loopback sign-in: a single-use
// authorization code bound to the S256 PKCE challenge and redirect_uri
// from the browser URL.
func (s *Server) IssueAuthCode(challenge, redirectURI string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	code := fmt.Sprintf("ac-%d-%s", s.nextID, strings.Repeat("z", 20))
	s.authCodes[code] = &authCode{challenge: challenge, redirectURI: redirectURI, issued: time.Now()}
	return code
}

// authorizeToken exchanges an authorization code (PKCE S256) for Key. A
// code is single-use: a replay of a delivered code revokes Key.
func (s *Server) authorizeToken(w http.ResponseWriter, body []byte) {
	var req struct {
		Code         string `json:"code"`
		CodeVerifier string `json:"code_verifier"`
		RedirectURI  string `json:"redirect_uri"`
	}
	oauthErr := func(code, desc string) {
		writeJSON(w, 400, map[string]any{"error": code, "code": code, "error_description": desc})
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Code == "" || req.CodeVerifier == "" || req.RedirectURI == "" {
		oauthErr("invalid_request", "code, code_verifier and redirect_uri are required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.authCodes[req.Code]
	ttl := s.AuthCodeTTL
	if ttl == 0 {
		ttl = 90 * time.Second
	}
	switch {
	case c == nil:
		oauthErr("invalid_grant", "unknown authorization code")
		return
	case c.used:
		if c.delivered {
			s.Revoked = true
		}
		oauthErr("invalid_grant", "the authorization code was already used")
		return
	}
	c.used = true
	sum := sha256.Sum256([]byte(req.CodeVerifier))
	switch {
	case time.Since(c.issued) > ttl:
		oauthErr("invalid_grant", "the authorization code expired")
	case base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge:
		oauthErr("invalid_grant", "code_verifier doesn't match the code_challenge")
	case req.RedirectURI != c.redirectURI:
		oauthErr("invalid_grant", "redirect_uri doesn't match")
	default:
		c.delivered = true
		writeJSON(w, 200, map[string]any{
			"api_key": Key, "key_prefix": Key[:len("mbx_")+12],
			"user": map[string]any{"id": 7, "github_login": "analyst", "name": "An Analyst"},
		})
	}
}

func (s *Server) object(key string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Objects[key]
}

func (s *Server) presign(w http.ResponseWriter, body []byte, turnstileOK, multipart bool) {
	var req struct {
		SHA256   string `json:"sha256"`
		Filename string `json:"filename"`
		Size     int64  `json:"size"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, 400, "body: "+err.Error())
		return
	}
	if len(req.SHA256) != 64 || req.Size <= 0 {
		writeErr(w, 400, "sha256 must be 64 lowercase-hex chars")
		return
	}
	if !turnstileOK {
		writeJSON(w, 403, map[string]any{"error": "turnstile verification failed", "error_codes": []string{"missing-input-response"}})
		return
	}
	s.mu.Lock()
	_, exists := s.Objects["samples/"+req.SHA256]
	s.mu.Unlock()
	if exists {
		writeJSON(w, 409, map[string]any{"error": "sample already uploaded; call finalize without uploading", "code": "sample_exists"})
		return
	}
	ticket := "tkt-" + req.SHA256
	if !multipart {
		raw, _ := hex.DecodeString(req.SHA256)
		writeJSON(w, 200, map[string]any{
			"put_url":       s.S3.URL + "/malbox/samples/" + req.SHA256 + "?X-Amz-Signature=cafe&X-Amz-Credential=AKIA",
			"put_headers":   map[string]string{"x-amz-checksum-sha256": base64.StdEncoding.EncodeToString(raw)},
			"s3_key":        "samples/" + req.SHA256,
			"expires_at":    time.Now().Add(10 * time.Minute),
			"upload_ticket": ticket,
		})
		return
	}
	n := int((req.Size + s.PartSize - 1) / s.PartSize)
	var urls []string
	for i := 1; i <= n; i++ {
		urls = append(urls, fmt.Sprintf("%s/malbox/samples/%s?partNumber=%d&uploadId=up1&X-Amz-Signature=cafe", s.S3.URL, req.SHA256, i))
	}
	writeJSON(w, 200, map[string]any{"upload_id": "up1", "s3_key": "samples/" + req.SHA256, "part_urls": urls, "part_size": s.PartSize, "expires_at": time.Now().Add(10 * time.Minute), "upload_ticket": ticket})
}

func (s *Server) assemble(sha, uploadID string, n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ps := s.parts[sha+"/"+uploadID]
	if len(ps) != n || n == 0 {
		return false
	}
	var all []byte
	for i := 1; i <= n; i++ {
		all = append(all, ps[i]...)
	}
	sum := sha256.Sum256(all)
	if hex.EncodeToString(sum[:]) != sha {
		return false
	}
	s.Objects["samples/"+sha] = all
	return true
}

func (s *Server) finalize(w http.ResponseWriter, r *http.Request, body []byte, turnstileOK, multipart bool) {
	var req struct {
		SHA256   string         `json:"sha256"`
		Filename string         `json:"filename"`
		Size     int64          `json:"size,omitempty"`
		UploadID string         `json:"upload_id"`
		Parts    []any          `json:"parts"`
		Spec     map[string]any `json:"spec"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, 400, "body: "+err.Error())
		return
	}
	if !turnstileOK && r.Header.Get("X-Upload-Ticket") != "tkt-"+req.SHA256 {
		writeJSON(w, 403, map[string]any{"error": "turnstile verification failed"})
		return
	}
	if multipart && !s.assemble(req.SHA256, req.UploadID, len(req.Parts)) {
		writeErr(w, 400, "bad parts")
		return
	}
	obj := s.object("samples/" + req.SHA256)
	if obj == nil {
		writeErr(w, 400, "object missing in S3; did the presigned PUT complete?")
		return
	}
	if req.Size > 0 && int64(len(obj)) != req.Size {
		writeErr(w, 400, "size mismatch")
		return
	}
	spec := req.Spec
	if spec == nil {
		spec = map[string]any{}
	}
	spec["filename"], spec["sample_sha"], spec["sample_size"] = req.Filename, req.SHA256, len(obj)
	j := s.newJob(spec)
	writeJSON(w, 201, map[string]any{"job_id": j["id"], "job": j})
}

func (s *Server) newJob(spec map[string]any) map[string]any {
	s.mu.Lock()
	s.nextID++
	id := fmt.Sprintf("%016x-%016x", s.nextID, s.nextID*7)
	s.mu.Unlock()
	doc := map[string]any{"id": id, "state": "queued", "submitted_at": time.Now().UTC()}
	for k, v := range spec {
		doc[k] = v
	}
	if doc["profile"] == nil || doc["profile"] == "" {
		doc["profile"] = "linux-test"
	}
	if doc["network"] == nil || doc["network"] == "" {
		doc["network"] = "simulated"
	}
	j := s.AddJob(doc)
	if s.OnNewJob != nil {
		s.OnNewJob(j)
	}
	return doc
}

// Job returns a job by id.
func (s *Server) Job(id string) *Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Jobs[id]
}

func (s *Server) getJob(w http.ResponseWriter, id string) {
	s.mu.Lock()
	j := s.Jobs[id]
	if j == nil {
		s.mu.Unlock()
		writeErr(w, 404, "no such job")
		return
	}
	j.polls++
	st, _ := j.Doc["state"].(string)
	if st != "completed" && st != "failed" && st != "cancelled" {
		if j.polls > j.CompleteAfter {
			final := j.FinalState
			if final == "" {
				final = "completed"
			}
			j.Doc["state"] = final
			if j.FinalVerdict != nil {
				j.Doc["verdict"] = j.FinalVerdict
			}
		} else {
			j.Doc["state"] = "running"
		}
	}
	doc := j.Doc
	s.mu.Unlock()
	writeJSON(w, 200, doc)
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request, user bool) {
	q := r.URL.Query()
	if q.Get("mine") == "1" && !user {
		writeErr(w, 401, "sign in to list your own jobs")
		return
	}
	limit := 100
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = min(n, 500)
	}
	s.mu.Lock()
	var out []map[string]any
	passedAfter := q.Get("after") == ""
	for _, id := range s.order {
		d := s.Jobs[id].Doc
		if !passedAfter {
			passedAfter = id == q.Get("after")
			continue
		}
		if v := q.Get("sha"); v != "" && d["sample_sha"] != v {
			continue
		}
		if v := q.Get("state"); v != "" && d["state"] != v {
			continue
		}
		if v := q.Get("label"); v != "" {
			found := false
			if ls, ok := d["labels"].([]any); ok {
				for _, l := range ls {
					found = found || l == v
				}
			}
			if ls, ok := d["labels"].([]string); ok {
				for _, l := range ls {
					found = found || l == v
				}
			}
			if !found {
				continue
			}
		}
		if v := q.Get("verdict"); v != "" {
			vd, _ := d["verdict"].(map[string]any)
			if vd == nil || vd["label"] != v {
				continue
			}
		}
		out = append(out, d)
		if len(out) == limit {
			break
		}
	}
	s.mu.Unlock()
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"jobs": out})
}

func (s *Server) events(w http.ResponseWriter, r *http.Request, id string) {
	s.mu.Lock()
	j := s.Jobs[id]
	evs := s.Events[id]
	s.mu.Unlock()
	if j == nil {
		writeErr(w, 404, "no such job")
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 2000
	}
	out := []map[string]any{}
	next := since
	base := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	for i := int(since); i < len(evs) && len(out) < limit; i++ {
		row := map[string]any{"offset": i, "kind": evs[i]["kind"], "payload": evs[i]["payload"], "created_at": base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)}
		out = append(out, row)
		next = int64(i + 1)
	}
	st, _ := j.Doc["state"].(string)
	writeJSON(w, 200, map[string]any{"events": out, "next_offset": next, "is_terminal": st == "completed" || st == "failed" || st == "cancelled"})
}

func (s *Server) serveS3(w http.ResponseWriter, r *http.Request) {
	body := s.record("s3", r)
	key := strings.TrimPrefix(r.URL.Path, "/malbox/")
	switch r.Method {
	case "PUT":
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "<Error><Message>presigned requests carry no Authorization</Message></Error>", 400)
			return
		}
		if int64(len(body)) != r.ContentLength {
			http.Error(w, "<Error><Message>length mismatch</Message></Error>", 400)
			return
		}
		sha := strings.TrimPrefix(key, "samples/")
		if pn := r.URL.Query().Get("partNumber"); pn != "" {
			n, _ := strconv.Atoi(pn)
			s.mu.Lock()
			k := sha + "/" + r.URL.Query().Get("uploadId")
			if s.parts[k] == nil {
				s.parts[k] = map[int][]byte{}
			}
			s.parts[k][n] = body
			s.mu.Unlock()
			w.Header().Set("ETag", fmt.Sprintf(`"etag-%d"`, n))
			w.WriteHeader(200)
			return
		}
		sum := sha256.Sum256(body)
		if r.Header.Get("x-amz-checksum-sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
			http.Error(w, "<Error><Message>checksum mismatch</Message></Error>", 400)
			return
		}
		s.mu.Lock()
		s.Objects[key] = body
		s.mu.Unlock()
		w.Header().Set("ETag", `"whole"`)
		w.WriteHeader(200)
	case "GET":
		s.mu.Lock()
		if s.S3Fail > 0 {
			s.S3Fail--
			s.mu.Unlock()
			http.Error(w, "error code: 1033", 530)
			return
		}
		s.mu.Unlock()
		b := s.object(key)
		if b == nil {
			http.Error(w, "<Error><Message>NoSuchKey</Message></Error>", 404)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		_, _ = w.Write(b)
	default:
		w.WriteHeader(405)
	}
}

// SortedKinds is the job's event kinds (tests).
func (s *Server) SortedKinds(id string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, e := range s.Events[id] {
		out = append(out, e["kind"].(string))
	}
	sort.Strings(out)
	return out
}
