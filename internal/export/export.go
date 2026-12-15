// Package export converts OverTop records to Elastic Common Schema (ECS) documents and
// ships them as NDJSON to a file, an HTTP endpoint or syslog. Destinations are always
// chosen explicitly by the operator; nothing is sent by default.
package export

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/detect"
	"github.com/huntandharden/OverTop/internal/storage"
)

type Doc map[string]any

func severity(c detect.Confidence) int {
	switch c {
	case detect.High:
		return 73
	case detect.Medium:
		return 47
	}
	return 21
}

// FromFinding maps a detection to an ECS alert-style document.
func FromFinding(f detect.Finding, host string, at time.Time) Doc {
	proc := Doc{"pid": f.PID, "name": f.Process, "command_line": f.CommandLine}
	if f.Parent != "" {
		proc["parent"] = Doc{"name": f.Parent}
	}
	return Doc{
		"@timestamp": at.UTC().Format(time.RFC3339Nano),
		"ecs":        Doc{"version": "8.11.0"},
		"event": Doc{"kind": "alert", "category": []string{"process"}, "type": []string{"info"},
			"module": "overtop", "dataset": "overtop.detection", "severity": severity(f.Confidence)},
		"host":    Doc{"name": host},
		"message": f.Title,
		"process": proc,
		"rule":    Doc{"id": f.RuleID, "name": f.Title, "description": f.Rationale},
		"threat": Doc{"framework": "MITRE ATT&CK",
			"technique": Doc{"id": []string{f.Technique}}},
		"labels": Doc{"confidence": string(f.Confidence)},
	}
}

// FromGovernorEvent maps an audit-log entry.
func FromGovernorEvent(e storage.GovernorEvent, host string) Doc {
	return Doc{
		"@timestamp": e.Timestamp.UTC().Format(time.RFC3339Nano),
		"ecs":        Doc{"version": "8.11.0"},
		"event": Doc{"kind": "event", "category": []string{"process"}, "type": []string{"change"},
			"action": e.Action, "module": "overtop", "dataset": "overtop.audit"},
		"host":    Doc{"name": host},
		"message": fmt.Sprintf("%s %s", e.Action, e.Details),
		"process": Doc{"pid": e.PID, "name": e.ProcessName},
		"labels":  Doc{"category": e.Category, "dry_run": e.DryRun},
	}
}

// NDJSON encodes docs one per line.
func NDJSON(docs []Doc) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, d := range docs {
		if err := enc.Encode(d); err != nil {
			return nil, err
		}
	}
	return b.Bytes(), nil
}

// Send writes the NDJSON payload to dest: a file path, http(s)://..., or
// syslog+udp://host:port / syslog+tcp://host:port (RFC 5424 framing, one doc per message).
func Send(ctx context.Context, dest string, docs []Doc) error {
	body, err := NDJSON(docs)
	if err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(dest, "http://") || strings.HasPrefix(dest, "https://"):
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, dest, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-ndjson")
		cl := &http.Client{Timeout: 15 * time.Second}
		resp, err := cl.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("export endpoint answered HTTP %d", resp.StatusCode)
		}
		return nil
	case strings.HasPrefix(dest, "syslog+"):
		u, err := url.Parse(dest)
		if err != nil {
			return err
		}
		network := strings.TrimPrefix(u.Scheme, "syslog+")
		if network != "udp" && network != "tcp" {
			return fmt.Errorf("syslog transport must be udp or tcp")
		}
		var d net.Dialer
		d.Timeout = 5 * time.Second
		conn, err := d.DialContext(ctx, network, u.Host)
		if err != nil {
			return err
		}
		defer conn.Close()
		host, _ := os.Hostname()
		for _, doc := range docs {
			line, _ := json.Marshal(doc)
			msg := fmt.Sprintf("<134>1 %s %s overtop - - - %s", time.Now().UTC().Format(time.RFC3339), host, line)
			if network == "tcp" {
				msg = fmt.Sprintf("%d %s", len(msg), msg) // RFC 6587 octet counting
			}
			if _, err := conn.Write([]byte(msg)); err != nil {
				return err
			}
		}
		return nil
	default:
		return os.WriteFile(dest, body, 0o600)
	}
}
