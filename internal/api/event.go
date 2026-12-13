// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Event is an events-feed row in the web UI's shape. Guest and host
// telemetry rows ("telemetry.proc.start", payload {ts, seq, source,
// fields}) lose the prefix and carry their own timestamp; control-plane
// rows (job_state, verdict_updated, artifact_ready, yara_hit,
// config_extracted, suricata_alert) are renamed (job.state, verdict, …)
// and their payload becomes the fields.
type Event struct {
	Offset int64          `json:"offset"`
	TS     time.Time      `json:"ts"`
	Kind   string         `json:"kind"`
	Source string         `json:"source"`
	Fields map[string]any `json:"fields"`
}

var controlKinds = map[string]string{
	"job_state":        "job.state",
	"verdict_updated":  "verdict",
	"artifact_ready":   "artifact",
	"yara_hit":         "yara.match",
	"suricata_alert":   "suricata.alert",
	"config_extracted": "config.extracted",
}

// Normalize turns a feed row into an Event.
func Normalize(r EventRow) Event {
	e := Event{Offset: r.Offset, Kind: r.Kind, Source: "backend", Fields: map[string]any{}}
	created, _ := time.Parse(time.RFC3339Nano, r.CreatedAt)
	e.TS = created
	var payload map[string]any
	_ = json.Unmarshal(r.Payload, &payload)
	if k, ok := strings.CutPrefix(r.Kind, "telemetry."); ok {
		e.Kind = k
		if f, ok := payload["fields"].(map[string]any); ok {
			e.Fields = f
		}
		if s, ok := payload["source"].(string); ok && s != "" {
			e.Source = s
		} else {
			e.Source = "guest"
		}
		if ts, ok := payload["ts"].(string); ok {
			if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
				e.TS = t
			}
		}
		return e
	}
	if k, ok := controlKinds[r.Kind]; ok {
		e.Kind = k
	}
	if payload != nil {
		e.Fields = payload
	}
	return e
}

// Str is a field as a string ("" when absent).
func (e Event) Str(k string) string {
	switch v := e.Fields[k].(type) {
	case string:
		return v
	case nil:
		return ""
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

// Int is a numeric field, ok=false when absent or not a number.
func (e Event) Int(k string) (int64, bool) {
	switch v := e.Fields[k].(type) {
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	}
	return 0, false
}

// Bool is a boolean field; absent reads as dflt.
func (e Event) Bool(k string, dflt bool) bool {
	if v, ok := e.Fields[k].(bool); ok {
		return v
	}
	return dflt
}

// MatchKind reports whether an event kind matches a filter: an exact kind
// ("net.dns"), a prefix ending in "." or "*" ("net.", "net*"), or the raw
// feed kind ("telemetry.net.dns", "yara_hit").
func MatchKind(kind, raw string, filters []string) bool {
	if len(filters) == 0 {
		return true
	}
	for _, f := range filters {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		p := strings.TrimSuffix(f, "*")
		switch {
		case f == kind || f == raw:
			return true
		case p != f || strings.HasSuffix(f, "."):
			if strings.HasPrefix(kind, p) || strings.HasPrefix(raw, p) {
				return true
			}
		case strings.HasPrefix(kind, f+"."):
			return true
		}
	}
	return false
}
