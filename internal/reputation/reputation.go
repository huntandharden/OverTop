// Package reputation hashes binaries and, only when the operator explicitly asks, looks
// the hash up at VirusTotal. Only the SHA-256 leaves the machine, never the file, the
// path or any other detail.
package reputation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const maxHashBytes = 512 << 20 // refuse to hash absurdly large files

// HashFile returns the lowercase hex SHA-256 of a regular file.
func HashFile(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > maxHashBytes {
		return "", fmt.Errorf("%s is too large to hash (%d bytes)", path, st.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Verdict is the summary of an online lookup.
type Verdict struct {
	Known      bool `json:"known"`
	Malicious  int  `json:"malicious"`
	Suspicious int  `json:"suspicious"`
	Harmless   int  `json:"harmless"`
	Undetected int  `json:"undetected"`
}

var ErrNoKey = errors.New("VT_API_KEY environment variable is not set")

// LookupVirusTotal queries the VirusTotal v3 file endpoint for a hash. baseURL is
// "https://www.virustotal.com" in production; tests point it at a local server.
func LookupVirusTotal(ctx context.Context, baseURL, sha256hex string) (*Verdict, error) {
	key := os.Getenv("VT_API_KEY")
	if key == "" {
		return nil, ErrNoKey
	}
	if len(sha256hex) != 64 {
		return nil, fmt.Errorf("not a SHA-256 hash")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v3/files/"+sha256hex, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-apikey", key)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return &Verdict{Known: false}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("VirusTotal answered HTTP %d", resp.StatusCode)
	}
	var body struct {
		Data struct {
			Attributes struct {
				Stats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Harmless   int `json:"harmless"`
					Undetected int `json:"undetected"`
				} `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&body); err != nil {
		return nil, err
	}
	s := body.Data.Attributes.Stats
	return &Verdict{Known: true, Malicious: s.Malicious, Suspicious: s.Suspicious, Harmless: s.Harmless, Undetected: s.Undetected}, nil
}
