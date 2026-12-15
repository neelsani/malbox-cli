// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"strings"
	"time"
)

// Job is the backend's model.Job (GET /v1/jobs/{id}).
type Job struct {
	ID                  string     `json:"id"`
	State               string     `json:"state"`
	Reason              string     `json:"reason,omitempty"`
	SubmittedAt         time.Time  `json:"submitted_at"`
	DispatchedAt        *time.Time `json:"dispatched_at,omitempty"`
	EndedAt             *time.Time `json:"ended_at,omitempty"`
	Kind                string     `json:"kind"`
	Filename            string     `json:"filename,omitempty"`
	SampleSHA           string     `json:"sample_sha,omitempty"`
	SampleSize          int64      `json:"sample_size,omitempty"`
	URL                 string     `json:"url,omitempty"`
	Command             string     `json:"command,omitempty"`
	Profile             string     `json:"profile"`
	Network             string     `json:"network"`
	TimeoutSecs         int        `json:"timeout_secs"`
	Labels              []string   `json:"labels,omitempty"`
	AllowInput          bool       `json:"allow_input,omitempty"`
	Requirements        []string   `json:"requirements,omitempty"`
	NodeID              string     `json:"node_id,omitempty"`
	RemoteJobID         string     `json:"remote_job_id,omitempty"`
	Verdict             *Verdict   `json:"verdict,omitempty"`
	AutoAnalyzeChildren bool       `json:"auto_analyze_children,omitempty"`
	ParentJobID         string     `json:"parent_job_id,omitempty"`
	ShowSubmitter       bool       `json:"show_submitter,omitempty"`
	Submitter           *struct {
		Name string `json:"name"`
	} `json:"submitter,omitempty"`
	// ShareSample: the server may upload the sample to third-party
	// services (every job since sharing stopped being an opt-in).
	ShareSample bool `json:"share_sample,omitempty"`
}

// Terminal reports whether the job can't change state any more.
func (j *Job) Terminal() bool { return TerminalState(j.State) }

// TerminalState reports whether a job state is final.
func TerminalState(s string) bool {
	return s == "completed" || s == "failed" || s == "cancelled"
}

// Name is the job's sample filename or URL.
func (j *Job) Name() string {
	if j.Kind == "url" {
		return j.URL
	}
	return j.Filename
}

// Verdict is a job's verdict. Two writers fill it: the behaviour engine
// (label benign|suspicious|malicious, max_severity, tag ids) and the
// detection scorer (label is a malware family when one is named, with
// families and hits).
type Verdict struct {
	Label       string          `json:"label"`
	Score       int             `json:"score"`
	MaxSeverity string          `json:"max_severity,omitempty"`
	TagCount    int             `json:"tag_count,omitempty"`
	IOCCount    int             `json:"ioc_count,omitempty"`
	Tags        json.RawMessage `json:"tags,omitempty"`
	Signature   string          `json:"signature,omitempty"`
	Families    []string        `json:"families,omitempty"`
	Hits        int             `json:"hits,omitempty"`
	Source      string          `json:"source,omitempty"`
}

// TagIDs is the verdict's tags as ids, whichever shape they came in
// (strings on the job record, objects on the live stream).
func (v *Verdict) TagIDs() []string {
	if v == nil || len(v.Tags) == 0 {
		return nil
	}
	var ids []string
	if json.Unmarshal(v.Tags, &ids) == nil {
		return ids
	}
	var tags []Tag
	if json.Unmarshal(v.Tags, &tags) == nil {
		for _, t := range tags {
			ids = append(ids, t.ID)
		}
	}
	return ids
}

// Verdict ranks, for --fail-on.
const (
	RankNone = iota
	RankBenign
	RankSuspicious
	RankMalicious
)

// Rank orders a verdict: no verdict, benign, suspicious, malicious. A label
// that names a malware family (the detection scorer's) is malicious.
func (v *Verdict) Rank() int {
	if v == nil || v.Label == "" {
		return RankNone
	}
	switch strings.ToLower(v.Label) {
	case "benign":
		return RankBenign
	case "suspicious":
		return RankSuspicious
	default:
		return RankMalicious
	}
}

// Class is the verdict's class: benign, suspicious, malicious or "".
func (v *Verdict) Class() string {
	switch v.Rank() {
	case RankBenign:
		return "benign"
	case RankSuspicious:
		return "suspicious"
	case RankMalicious:
		return "malicious"
	}
	return ""
}

// Tag is a behaviour tag (behavior-report.json).
type Tag struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    int      `json:"severity"`
	MITREIDs    []string `json:"mitre_ids,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
	Hits        int      `json:"hits"`
}

// SeverityName is the behaviour engine's name for a tag severity.
func SeverityName(s int) string {
	switch s {
	case 1:
		return "info"
	case 2:
		return "low"
	case 3:
		return "medium"
	case 4:
		return "high"
	case 5:
		return "critical"
	}
	return "unknown"
}

// IOC is one behavior-report.json indicator.
type IOC struct {
	Kind    string   `json:"kind"`
	Value   string   `json:"value"`
	Sources []string `json:"sources,omitempty"`
	Hits    int      `json:"hits"`
}

// BehaviorReport is behavior-report.json, the run's final report.
type BehaviorReport struct {
	Tags    []Tag            `json:"tags"`
	Verdict Verdict          `json:"verdict"`
	IOCs    map[string][]IOC `json:"iocs"`
}

// ConfigReport is config-report.json (malware config extraction).
type ConfigReport struct {
	SchemaVersion int `json:"schema_version"`
	Extractors    []struct {
		Name         string `json:"name"`
		Status       string `json:"status"`
		DurationMS   int    `json:"duration_ms"`
		Error        string `json:"error,omitempty"`
		FindingCount int    `json:"finding_count"`
	} `json:"extractors"`
	Findings  []ConfigFinding `json:"findings"`
	Aggregate struct {
		Families     []string `json:"families"`
		C2           []string `json:"c2"`
		URLs         []string `json:"urls"`
		Mutex        []string `json:"mutex"`
		Capabilities []string `json:"capabilities"`
		Confidence   int      `json:"confidence"`
	} `json:"aggregate"`
}

// ConfigFinding is one extractor's finding.
type ConfigFinding struct {
	Extractor  string         `json:"extractor"`
	Family     string         `json:"family,omitempty"`
	Version    string         `json:"version,omitempty"`
	Campaign   string         `json:"campaign,omitempty"`
	Botnet     string         `json:"botnet,omitempty"`
	Confidence int            `json:"confidence,omitempty"`
	C2         []string       `json:"c2,omitempty"`
	URLs       []string       `json:"urls,omitempty"`
	Mutex      []string       `json:"mutex,omitempty"`
	Raw        map[string]any `json:"raw,omitempty"`
}

// Artifact is a row of GET /v1/jobs/{id}/artifacts.
type Artifact struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	S3Key  string `json:"s3_key,omitempty"`
}

// LiveMalware reports whether an artifact kind is live malware: the
// sample, what it dropped, files fetched from the guest, and dumps. The
// web UI asks before downloading these and saves them as <sha256>.bin.
func LiveMalware(kind string) bool {
	switch kind {
	case "sample", "dropped-file", "query-file", "process-dump", "memory-dump":
		return true
	}
	return false
}

// EventRow is a row of GET /v1/jobs/{id}/events.
type EventRow struct {
	Offset    int64           `json:"offset"`
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	CreatedAt string          `json:"created_at,omitempty"`
}

// EventsPage is the events endpoint's answer.
type EventsPage struct {
	Events     []EventRow `json:"events"`
	NextOffset int64      `json:"next_offset"`
	IsTerminal bool       `json:"is_terminal"`
}

// Node is a row of GET /v1/nodes (public: no address).
type Node struct {
	ID            string    `json:"id"`
	Profiles      []string  `json:"profiles"`
	Capabilities  []string  `json:"capabilities,omitempty"`
	FreeSlots     int       `json:"free_slots"`
	MaxSlots      int       `json:"max_slots"`
	Region        string    `json:"region"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
	FirstSeen     time.Time `json:"first_seen"`
}

// ServerConfig is GET /v1/config.
type ServerConfig struct {
	Auth struct {
		Enabled   bool   `json:"enabled"`
		Required  bool   `json:"required"`
		LoginURL  string `json:"login_url,omitempty"`
		LoginWith string `json:"login_with,omitempty"`
	} `json:"auth"`
	Turnstile struct {
		Enabled bool   `json:"enabled"`
		Sitekey string `json:"sitekey,omitempty"`
	} `json:"turnstile"`
	Intel *struct {
		Enabled   bool     `json:"enabled"`
		Providers []string `json:"providers"`
	} `json:"intel,omitempty"`
	APIKeys *struct {
		Enabled bool `json:"enabled"`
	} `json:"api_keys,omitempty"`
}

// User is the signed-in user (GET /v1/auth/me).
type User struct {
	ID          int64  `json:"id"`
	GithubLogin string `json:"github_login"`
	Name        string `json:"name,omitempty"`
	Email       string `json:"email,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
}

// Me is GET /v1/auth/me.
type Me struct {
	Authenticated bool  `json:"authenticated"`
	User          *User `json:"user,omitempty"`
}

// IntelResult is one provider's answer in GET /v1/samples/{sha}/intel.
type IntelResult struct {
	Provider     string   `json:"provider"`
	Status       string   `json:"status"`
	FetchedAt    string   `json:"fetched_at,omitempty"`
	SubmissionID string   `json:"submission_id,omitempty"`
	Verdict      string   `json:"verdict,omitempty"`
	Score        *int     `json:"score,omitempty"`
	Family       string   `json:"family,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	FirstSeen    string   `json:"first_seen,omitempty"`
	LastSeen     string   `json:"last_seen,omitempty"`
	WebURL       string   `json:"web_url,omitempty"`
	Error        string   `json:"error,omitempty"`
}

// Intel is GET /v1/samples/{sha}/intel.
type Intel struct {
	SHA256    string        `json:"sha256"`
	FetchedAt string        `json:"fetched_at"`
	Providers []IntelResult `json:"providers"`
}

// Spec is a submission's settings (the backend's model.SubmitRequest).
type Spec struct {
	Kind                string   `json:"kind,omitempty"`
	URL                 string   `json:"url,omitempty"`
	Filename            string   `json:"filename,omitempty"`
	Profile             string   `json:"profile,omitempty"`
	Network             string   `json:"network,omitempty"`
	TimeoutSecs         int      `json:"timeout_secs,omitempty"`
	Command             string   `json:"command,omitempty"`
	Labels              []string `json:"labels,omitempty"`
	AllowInput          bool     `json:"allow_input,omitempty"`
	AutoAnalyzeChildren bool     `json:"auto_analyze_children,omitempty"`
	ParentJobID         string   `json:"parent_job_id,omitempty"`
	ShowSubmitter       bool     `json:"show_submitter,omitempty"`
}

// ArchiveResult is POST /v1/jobs/finalize-archive's answer.
type ArchiveResult struct {
	Extracted int `json:"extracted"`
	Jobs      []struct {
		ID       string `json:"id"`
		Filename string `json:"filename"`
		SHA256   string `json:"sha256"`
	} `json:"jobs"`
	Dropped []struct {
		Name   string `json:"name"`
		Reason string `json:"reason"`
	} `json:"dropped,omitempty"`
}
