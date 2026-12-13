// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// MultipartThreshold: above this a file is uploaded in parts. No request
// through Cloudflare may exceed its 100 MB body cap (the web UI's value).
// A variable for tests.
var MultipartThreshold int64 = 80 << 20

// MaxSampleBytes is the server's sample cap.
const MaxSampleBytes = 512 << 20

// PartConcurrency is the number of parallel part PUTs.
const PartConcurrency = 3

// Upload is a local file to send.
type Upload struct {
	Path     string
	Filename string // what the job is called; the path's base name by default
	SHA256   string // computed when empty
	Size     int64
}

// UploadEvent reports progress: "hashed", "exists", "presigned", "put",
// "part", "finalized".
type UploadEvent struct {
	Stage string
	Done  int
	Total int
}

// UploadOptions tunes an upload.
type UploadOptions struct {
	Progress func(UploadEvent)
}

// Uploaded is what an upload leaves for the finalize.
type uploaded struct {
	ticket    string
	uploadID  string
	parts     []CompletePart
	multipart bool
}

// CompletePart is one part of a multipart upload.
type CompletePart struct {
	PartNumber int    `json:"part_number"`
	ETag       string `json:"etag"`
}

type presignResp struct {
	PutURL       string            `json:"put_url"`
	PutHeaders   map[string]string `json:"put_headers"`
	S3Key        string            `json:"s3_key"`
	ExpiresAt    time.Time         `json:"expires_at"`
	UploadTicket string            `json:"upload_ticket"`
}

type presignMultipartResp struct {
	UploadID     string    `json:"upload_id"`
	S3Key        string    `json:"s3_key"`
	PartURLs     []string  `json:"part_urls"`
	PartSize     int64     `json:"part_size"`
	ExpiresAt    time.Time `json:"expires_at"`
	UploadTicket string    `json:"upload_ticket"`
}

// Prepare stats and hashes a file.
func Prepare(path string) (*Upload, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if st.Size() == 0 {
		return nil, fmt.Errorf("%s: empty file", path)
	}
	if st.Size() > MaxSampleBytes {
		return nil, fmt.Errorf("%s: %d bytes is over the server's %d MiB sample cap", path, st.Size(), MaxSampleBytes>>20)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return &Upload{Path: path, Filename: filepath.Base(path), SHA256: hex.EncodeToString(h.Sum(nil)), Size: st.Size()}, nil
}

// SubmitFile uploads a file (unless the server already has its bytes) and
// queues a job for it: presign, PUT to storage, finalize.
func (c *Client) SubmitFile(ctx context.Context, up *Upload, spec Spec, opt UploadOptions) (*Job, error) {
	u, err := c.upload(ctx, up, opt)
	if err != nil {
		return nil, err
	}
	spec.Kind, spec.Filename = "file", up.Filename
	path := "/v1/jobs/finalize"
	body := map[string]any{"sha256": up.SHA256, "filename": up.Filename, "size": up.Size, "spec": spec}
	if u.multipart {
		path = "/v1/jobs/finalize-multipart"
		body = map[string]any{"sha256": up.SHA256, "filename": up.Filename, "upload_id": u.uploadID, "parts": u.parts, "spec": spec}
	}
	var out struct {
		JobID string `json:"job_id"`
		Job   Job    `json:"job"`
	}
	if err := c.JSON(ctx, Request{Method: http.MethodPost, Path: path, Body: body, Header: ticketHeader(u.ticket)}, &out); err != nil {
		return nil, err
	}
	opt.progress(UploadEvent{Stage: "finalized"})
	if out.Job.ID == "" {
		out.Job.ID = out.JobID
	}
	return &out.Job, nil
}

// SubmitArchive uploads an archive and has the server expand it into one
// job per Windows runnable inside (signed-in only; one of the user's
// daily bulk slots). password is tried before the server's common list
// (infected, malware, …).
func (c *Client) SubmitArchive(ctx context.Context, up *Upload, password string, spec Spec, opt UploadOptions) (*ArchiveResult, error) {
	u, err := c.upload(ctx, up, opt)
	if err != nil {
		return nil, err
	}
	if u.multipart {
		body := map[string]any{"sha256": up.SHA256, "upload_id": u.uploadID, "parts": u.parts}
		if err := c.JSON(ctx, Request{Method: http.MethodPost, Path: "/v1/jobs/complete-multipart", Body: body}, nil); err != nil {
			return nil, err
		}
	}
	spec.Kind, spec.Filename = "file", up.Filename
	body := map[string]any{"sha256": up.SHA256, "filename": up.Filename, "password": password, "spec": spec}
	var out ArchiveResult
	err = c.JSON(ctx, Request{Method: http.MethodPost, Path: "/v1/jobs/finalize-archive", Body: body, Header: ticketHeader(u.ticket)}, &out)
	if err != nil {
		return nil, err
	}
	opt.progress(UploadEvent{Stage: "finalized"})
	return &out, nil
}

// Rerun queues a new job for a sample the server already stores.
func (c *Client) Rerun(ctx context.Context, sha, filename string, spec Spec) (*Job, error) {
	spec.Kind, spec.Filename = "file", filename
	var out struct {
		JobID string `json:"job_id"`
		Job   Job    `json:"job"`
	}
	body := map[string]any{"sha256": sha, "filename": filename, "spec": spec}
	if err := c.JSON(ctx, Request{Method: http.MethodPost, Path: "/v1/jobs/finalize", Body: body}, &out); err != nil {
		return nil, err
	}
	if out.Job.ID == "" {
		out.Job.ID = out.JobID
	}
	return &out.Job, nil
}

// SubmitURL queues a URL job: POST /v1/jobs with kind=url.
func (c *Client) SubmitURL(ctx context.Context, target string, spec Spec) (*Job, error) {
	spec.Kind, spec.URL = "url", target
	var j Job
	return &j, c.JSON(ctx, Request{Method: http.MethodPost, Path: "/v1/jobs", Body: spec}, &j)
}

func ticketHeader(t string) http.Header {
	if t == "" {
		return nil
	}
	return http.Header{"X-Upload-Ticket": {t}}
}

func (o UploadOptions) progress(e UploadEvent) {
	if o.Progress != nil {
		o.Progress(e)
	}
}

// upload puts the bytes in storage unless they are already there.
func (c *Client) upload(ctx context.Context, up *Upload, opt UploadOptions) (*uploaded, error) {
	exists, _, err := c.SampleExists(ctx, up.SHA256)
	if err != nil {
		return nil, err
	}
	if exists {
		opt.progress(UploadEvent{Stage: "exists"})
		return &uploaded{}, nil
	}
	req := map[string]any{"sha256": up.SHA256, "filename": up.Filename, "size": up.Size}
	if up.Size <= MultipartThreshold {
		var p presignResp
		ticket, existed, err := c.presign(ctx, "/v1/jobs/presign", req, &p)
		if err != nil || existed {
			opt.progress(UploadEvent{Stage: "exists"})
			return &uploaded{ticket: ticket}, err
		}
		opt.progress(UploadEvent{Stage: "presigned"})
		if err := c.putSingle(ctx, up, &p); err != nil {
			return nil, err
		}
		opt.progress(UploadEvent{Stage: "put", Done: 1, Total: 1})
		return &uploaded{ticket: p.UploadTicket}, nil
	}
	var p presignMultipartResp
	ticket, existed, err := c.presign(ctx, "/v1/jobs/presign-multipart", req, &p)
	if err != nil || existed {
		opt.progress(UploadEvent{Stage: "exists"})
		return &uploaded{ticket: ticket}, err
	}
	opt.progress(UploadEvent{Stage: "presigned", Total: len(p.PartURLs)})
	parts, err := c.putParts(ctx, up, &p, opt)
	if err != nil {
		// best effort: the bucket's stale-upload cleanup is the backstop
		abort := map[string]any{"sha256": up.SHA256, "upload_id": p.UploadID}
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		_ = c.JSON(actx, Request{Method: http.MethodPost, Path: "/v1/jobs/abort-multipart", Body: abort}, nil)
		cancel()
		return nil, err
	}
	return &uploaded{ticket: p.UploadTicket, uploadID: p.UploadID, parts: parts, multipart: true}, nil
}

// presign asks for an upload URL. existed: the server answered 409
// sample_exists (the bytes landed since the existence check): no upload,
// finalize directly, with the 409's ticket if it carried one.
func (c *Client) presign(ctx context.Context, path string, req any, out any) (ticket string, existed bool, err error) {
	err = c.JSON(ctx, Request{Method: http.MethodPost, Path: path, Body: req}, out)
	var e *Error
	if errors.As(err, &e) && e.Status == http.StatusConflict && e.Code == "sample_exists" {
		var b struct {
			UploadTicket string `json:"upload_ticket"`
		}
		_ = json.Unmarshal(e.Body, &b)
		return b.UploadTicket, true, nil
	}
	return "", false, err
}

// ChecksumB64 is how S3 spells x-amz-checksum-sha256: base64 of the raw
// digest.
func ChecksumB64(shaHex string) string {
	b, err := hex.DecodeString(shaHex)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}

// checkStorageURL refuses a presigned URL that would downgrade to plain
// HTTP from an HTTPS API.
func (c *Client) checkStorageURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("server gave a bad upload URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && c.base.Scheme == "http") {
		return nil, fmt.Errorf("refusing a non-https upload URL (%s)", u.Host)
	}
	return u, nil
}

// putSingle PUTs the whole file with the presign's signed headers.
func (c *Client) putSingle(ctx context.Context, up *Upload, p *presignResp) error {
	for k, v := range p.PutHeaders {
		if strings.EqualFold(k, "x-amz-checksum-sha256") && v != ChecksumB64(up.SHA256) {
			return fmt.Errorf("presign: the upload is signed for checksum %s, not this file's %s", v, ChecksumB64(up.SHA256))
		}
	}
	u, err := c.checkStorageURL(p.PutURL)
	if err != nil {
		return err
	}
	_, err = c.putRange(ctx, u, up.Path, 0, up.Size, p.PutHeaders)
	return err
}

// putParts uploads each part (concurrently) and collects their ETags.
func (c *Client) putParts(ctx context.Context, up *Upload, p *presignMultipartResp, opt UploadOptions) ([]CompletePart, error) {
	if p.PartSize <= 0 || len(p.PartURLs) == 0 {
		return nil, errors.New("presign-multipart: no parts")
	}
	if int64(len(p.PartURLs)) != (up.Size+p.PartSize-1)/p.PartSize {
		return nil, fmt.Errorf("presign-multipart: %d part URLs for %d bytes in %d-byte parts", len(p.PartURLs), up.Size, p.PartSize)
	}
	urls := make([]*url.URL, len(p.PartURLs))
	for i, raw := range p.PartURLs {
		u, err := c.checkStorageURL(raw)
		if err != nil {
			return nil, err
		}
		urls[i] = u
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	parts := make([]CompletePart, len(urls))
	next := make(chan int)
	var (
		mu       sync.Mutex
		firstErr error
		done     int
		wg       sync.WaitGroup
	)
	for w := 0; w < min(PartConcurrency, len(urls)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				off := int64(i) * p.PartSize
				n := min(p.PartSize, up.Size-off)
				etag, err := c.putRange(ctx, urls[i], up.Path, off, n, nil)
				mu.Lock()
				if err != nil && firstErr == nil {
					firstErr = fmt.Errorf("part %d: %w", i+1, err)
					cancel()
				}
				if err == nil {
					parts[i] = CompletePart{PartNumber: i + 1, ETag: etag}
					done++
					opt.progress(UploadEvent{Stage: "part", Done: done, Total: len(urls)})
				}
				mu.Unlock()
			}
		}()
	}
	for i := range urls {
		select {
		case next <- i:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(next)
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return parts, nil
}

// putRange PUTs bytes [off, off+n) of a file to a presigned URL, without
// the API key, and returns the ETag (quotes stripped).
func (c *Client) putRange(ctx context.Context, u *url.URL, path string, off, n int64, headers map[string]string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), io.NewSectionReader(f, off, n))
	if err != nil {
		return "", err
	}
	req.ContentLength = n
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", c.UserAgent)
	for k, v := range headers {
		if strings.EqualFold(k, "authorization") || strings.EqualFold(k, "content-length") || strings.EqualFold(k, "host") {
			continue
		}
		req.Header.Set(k, v)
	}
	c.logf("-> PUT %s (%d bytes)", logURL(u), n)
	resp, err := c.Storage.Do(req)
	if err != nil {
		return "", c.scrub(err)
	}
	defer resp.Body.Close()
	c.logf("<- %d PUT %s", resp.StatusCode, u.Host)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", &Error{Status: resp.StatusCode, Method: "PUT", Path: u.Host, Message: storageMessage(b)}
	}
	return strings.Trim(resp.Header.Get("ETag"), `"`), nil
}
