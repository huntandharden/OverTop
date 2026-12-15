package docker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// ContainerSummary holds read-only container telemetry, Compose metadata, and live CPU/RAM usage.
type ContainerSummary struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Image          string  `json:"image"`
	State          string  `json:"state"`  // running, exited, paused, restarting
	Status         string  `json:"status"` // e.g. "Up 2 hours (healthy)"
	Health         string  `json:"health"` // healthy, unhealthy, starting, none
	ComposeProject string  `json:"compose_project,omitempty"`
	ComposeService string  `json:"compose_service,omitempty"`
	Ports          string  `json:"ports,omitempty"`
	CPUPercent     float64 `json:"cpu_percent"`
	MemUsedBytes   uint64  `json:"mem_used_bytes"`
	MemLimitBytes  uint64  `json:"mem_limit_bytes"`
	MemPercent     float64 `json:"mem_percent"`
}

// ComposeGroup aggregates containers belonging to the same Docker Compose project.
type ComposeGroup struct {
	Project       string             `json:"project"`
	RunningCount  int                `json:"running_count"`
	TotalCount    int                `json:"total_count"`
	TotalCPU      float64            `json:"total_cpu_percent"`
	TotalMemBytes uint64             `json:"total_mem_bytes"`
	Containers    []ContainerSummary `json:"containers"`
}

// Client speaks Docker Engine REST API over local Windows Named Pipe or macOS Unix Socket
// with zero external Docker CLI dependency.
type Client struct {
	endpoint string
	httpCli  *http.Client
}

// NewAuto discovers the active user's local Docker context/socket and returns a ready Client.
func NewAuto() *Client {
	ep := DiscoverEndpoint()
	return NewWithEndpoint(ep)
}

func NewWithEndpoint(endpoint string) *Client {
	tr := &http.Transport{
		DisableKeepAlives: false,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialDockerEndpoint(ctx, endpoint, 2*time.Second)
		},
	}
	return &Client{
		endpoint: endpoint,
		httpCli: &http.Client{
			Transport: tr,
			Timeout:   4 * time.Second,
		},
	}
}

func (c *Client) Endpoint() string {
	return c.endpoint
}

// Ping checks whether a local Docker daemon is reachable.
func (c *Client) Ping(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/_ping", nil)
	if err != nil {
		return false
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

type rawDockerContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Status string            `json:"Status"`
	Labels map[string]string `json:"Labels"`
	Ports  []struct {
		IP          string `json:"IP"`
		PrivatePort uint16 `json:"PrivatePort"`
		PublicPort  uint16 `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
}

type rawDockerStats struct {
	CPUStats struct {
		CPUUsage struct {
			TotalUsage  uint64   `json:"total_usage"`
			PercpuUsage []uint64 `json:"percpu_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
		OnlineCPUs     uint32 `json:"online_cpus"`
	} `json:"cpu_stats"`
	PreCPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
	} `json:"precpu_stats"`
	MemoryStats struct {
		Usage uint64            `json:"usage"`
		Limit uint64            `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
}

// ListContainers enumerates local containers, enriches running containers with live CPU/RAM metrics,
// and filters by name, ID, image, or Compose project.
func (c *Client) ListContainers(ctx context.Context, includeStopped bool, query string) ([]ContainerSummary, error) {
	url := "http://docker/containers/json?all=0"
	if includeStopped {
		url = "http://docker/containers/json?all=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect local Docker (%s): %w", c.endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("docker API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var raw []rawDockerContainer
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}

	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]ContainerSummary, 0, len(raw))
	for _, rc := range raw {
		shortID := rc.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := shortID
		if len(rc.Names) > 0 {
			name = strings.TrimPrefix(rc.Names[0], "/")
		}
		proj := rc.Labels["com.docker.compose.project"]
		svc := rc.Labels["com.docker.compose.service"]

		if q != "" {
			if !strings.Contains(strings.ToLower(name), q) &&
				!strings.Contains(strings.ToLower(shortID), q) &&
				!strings.Contains(strings.ToLower(rc.Image), q) &&
				!strings.Contains(strings.ToLower(proj), q) {
				continue
			}
		}

		var portParts []string
		for _, p := range rc.Ports {
			if p.PublicPort > 0 {
				portParts = append(portParts, fmt.Sprintf("%d->%d/%s", p.PublicPort, p.PrivatePort, p.Type))
			} else if p.PrivatePort > 0 {
				portParts = append(portParts, fmt.Sprintf("%d/%s", p.PrivatePort, p.Type))
			}
		}

		out = append(out, ContainerSummary{
			ID:             shortID,
			Name:           name,
			Image:          rc.Image,
			State:          rc.State,
			Status:         rc.Status,
			Health:         extractHealthBadge(rc.Status),
			ComposeProject: proj,
			ComposeService: svc,
			Ports:          strings.Join(portParts, ", "),
		})
	}

	// Fetch live CPU/memory stats concurrently for up to 16 running containers
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i := range out {
		if out[i].State != "running" {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			sCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer cancel()
			if cpuPct, memUsed, memLim, memPct, ok := c.fetchOneShotStats(sCtx, out[idx].ID); ok {
				out[idx].CPUPercent = cpuPct
				out[idx].MemUsedBytes = memUsed
				out[idx].MemLimitBytes = memLim
				out[idx].MemPercent = memPct
			}
		}(i)
	}
	wg.Wait()

	sort.Slice(out, func(i, j int) bool {
		if out[i].State != out[j].State {
			return out[i].State == "running"
		}
		if out[i].CPUPercent != out[j].CPUPercent {
			return out[i].CPUPercent > out[j].CPUPercent
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (c *Client) fetchOneShotStats(ctx context.Context, id string) (cpuPct float64, memUsed, memLim uint64, memPct float64, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://docker/containers/%s/stats?stream=false", id), nil)
	if err != nil {
		return 0, 0, 0, 0, false
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return 0, 0, 0, 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, 0, 0, false
	}

	var st rawDockerStats
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return 0, 0, 0, 0, false
	}
	cpuPct, memUsed, memLim, memPct = CalculateContainerMetrics(st)
	return cpuPct, memUsed, memLim, memPct, true
}

// CalculateContainerMetrics computes Docker CLI-equivalent CPU % and working-set RAM.
func CalculateContainerMetrics(st rawDockerStats) (cpuPct float64, memUsed, memLim uint64, memPct float64) {
	if st.CPUStats.CPUUsage.TotalUsage >= st.PreCPUStats.CPUUsage.TotalUsage &&
		st.CPUStats.SystemCPUUsage > st.PreCPUStats.SystemCPUUsage {
		cpuDelta := float64(st.CPUStats.CPUUsage.TotalUsage - st.PreCPUStats.CPUUsage.TotalUsage)
		sysDelta := float64(st.CPUStats.SystemCPUUsage - st.PreCPUStats.SystemCPUUsage)
		cpus := float64(st.CPUStats.OnlineCPUs)
		if cpus == 0 {
			cpus = float64(len(st.CPUStats.CPUUsage.PercpuUsage))
		}
		if cpus == 0 {
			cpus = 1
		}
		if sysDelta > 0 {
			cpuPct = (cpuDelta / sysDelta) * cpus * 100.0
		}
	}

	memUsed = st.MemoryStats.Usage
	if inactiveFile, exists := st.MemoryStats.Stats["inactive_file"]; exists && memUsed > inactiveFile {
		memUsed -= inactiveFile
	} else if cache, exists := st.MemoryStats.Stats["cache"]; exists && memUsed > cache {
		memUsed -= cache
	}
	memLim = st.MemoryStats.Limit
	if memLim > 0 {
		memPct = (float64(memUsed) / float64(memLim)) * 100.0
	}
	return cpuPct, memUsed, memLim, memPct
}

// GroupByCompose groups containers by their com.docker.compose.project label.
func GroupByCompose(containers []ContainerSummary) []ComposeGroup {
	byProj := make(map[string]*ComposeGroup)
	for _, ct := range containers {
		proj := ct.ComposeProject
		if proj == "" {
			proj = "(standalone)"
		}
		grp, exists := byProj[proj]
		if !exists {
			grp = &ComposeGroup{Project: proj}
			byProj[proj] = grp
		}
		grp.TotalCount++
		if ct.State == "running" {
			grp.RunningCount++
		}
		grp.TotalCPU += ct.CPUPercent
		grp.TotalMemBytes += ct.MemUsedBytes
		grp.Containers = append(grp.Containers, ct)
	}

	out := make([]ComposeGroup, 0, len(byProj))
	for _, g := range byProj {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Project == "(standalone)" {
			return false
		}
		if out[j].Project == "(standalone)" {
			return true
		}
		return out[i].Project < out[j].Project
	})
	return out
}

// TailLogs fetches and demultiplexes the last N lines (default 200) of container stdout/stderr logs.
func (c *Client) TailLogs(ctx context.Context, containerIDOrName string, tailLines int) ([]string, error) {
	if tailLines <= 0 || tailLines > 1000 {
		tailLines = 200
	}
	url := fmt.Sprintf("http://docker/containers/%s/logs?stdout=1&stderr=1&timestamps=1&tail=%d", containerIDOrName, tailLines)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("docker logs HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, err
	}
	return DemuxDockerLogStream(raw), nil
}

// DemuxDockerLogStream strips Docker's 8-byte multiplexed stream headers ([type,0,0,0,lenBE32])
// while gracefully handling raw TTY container streams.
func DemuxDockerLogStream(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}

	var plain bytes.Buffer
	// Detect Docker multiplexed header signature: byte[0] in {0,1,2} and bytes[1..3] == 0
	if len(raw) >= 8 && raw[0] <= 2 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 {
		pos := 0
		validFrames := true
		for pos+8 <= len(raw) {
			frameLen := int(binary.BigEndian.Uint32(raw[pos+4 : pos+8]))
			if frameLen < 0 || pos+8+frameLen > len(raw) {
				validFrames = false
				break
			}
			plain.Write(raw[pos+8 : pos+8+frameLen])
			pos += 8 + frameLen
		}
		if !validFrames && plain.Len() == 0 {
			plain.Write(raw)
		}
	} else {
		plain.Write(raw)
	}

	var lines []string
	sc := bufio.NewScanner(&plain)
	buf := make([]byte, 64*1024)
	sc.Buffer(buf, 512*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}

func extractHealthBadge(status string) string {
	lower := strings.ToLower(status)
	switch {
	case strings.Contains(lower, "(healthy)"):
		return "healthy"
	case strings.Contains(lower, "(unhealthy)"):
		return "unhealthy"
	case strings.Contains(lower, "(health: starting)"):
		return "starting"
	default:
		return "none"
	}
}

// DiscoverEndpoint inspects DOCKER_HOST, ~/.docker/config.json active context,
// and standard Windows Named Pipes / macOS Unix Sockets (Docker Desktop, OrbStack, Colima).
func DiscoverEndpoint() string {
	if envHost := strings.TrimSpace(os.Getenv("DOCKER_HOST")); envHost != "" {
		return normalizeEndpoint(envHost)
	}
	if ctxHost := readActiveDockerContextHost(); ctxHost != "" {
		return normalizeEndpoint(ctxHost)
	}

	if runtime.GOOS == "windows" {
		return `\\.\pipe\docker_engine`
	}

	home, _ := os.UserHomeDir()
	candidates := []string{
		"/var/run/docker.sock",
		filepath.Join(home, ".docker/run/docker.sock"),
		filepath.Join(home, ".orbstack/run/docker.sock"),
		filepath.Join(home, ".colima/default/docker.sock"),
		filepath.Join(home, ".rd/docker.sock"),
	}
	for _, cand := range candidates {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return "/var/run/docker.sock"
}

func normalizeEndpoint(raw string) string {
	switch {
	case strings.HasPrefix(raw, "npipe://"):
		trimmed := strings.TrimPrefix(raw, "npipe://")
		return filepath.FromSlash(trimmed)
	case strings.HasPrefix(raw, "unix://"):
		return strings.TrimPrefix(raw, "unix://")
	default:
		return raw
	}
}

func readActiveDockerContextHost() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	cfgPath := filepath.Join(home, ".docker", "config.json")
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		return ""
	}
	var parsed struct {
		CurrentContext string `json:"currentContext"`
	}
	if json.Unmarshal(rawCfg, &parsed) != nil || parsed.CurrentContext == "" || parsed.CurrentContext == "default" {
		return ""
	}

	metaGlob := filepath.Join(home, ".docker", "contexts", "meta", "*", "meta.json")
	matches, _ := filepath.Glob(metaGlob)
	for _, m := range matches {
		rawMeta, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		var meta struct {
			Name      string `json:"Name"`
			Endpoints map[string]struct {
				Host string `json:"Host"`
			} `json:"Endpoints"`
		}
		if json.Unmarshal(rawMeta, &meta) == nil && meta.Name == parsed.CurrentContext {
			if ep, ok := meta.Endpoints["docker"]; ok && ep.Host != "" {
				return ep.Host
			}
		}
	}
	return ""
}
