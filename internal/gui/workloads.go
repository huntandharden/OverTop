package gui

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/docker"
)

func workloadKind(name string) string {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".exe")
	switch n {
	case "vmmemwsl":
		return "WSL"
	case "vmmem":
		return "VM"
	case "docker desktop", "com.docker.backend", "dockerd", "docker desktop backend":
		return "Docker"
	case "ollama", "ollama app", "ollama_llama_server", "llama-server", "llama-cli", "lm studio", "lm-studio", "localai", "vllm", "llamafile", "jan", "text-generation-launcher":
		return "AI"
	}
	return ""
}

// Workload discovery runs only on demand. Host, VM and container counters
// overlap and deliberately never contribute to a combined total.
func (s *Server) workloads(w http.ResponseWriter, r *http.Request) {
	ws := s.eng.Sampler().Latest()
	if ws == nil || ws.System == nil {
		writeErrResp(w, 503, "No sample")
		return
	}
	rows := map[string][]sampleRow{}
	for i := range ws.Processes {
		p := &ws.Processes[i]
		if k := workloadKind(p.Name); k != "" {
			rows[k] = append(rows[k], basicRow(p))
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var distros []string
	if len(rows["WSL"]) > 0 || len(rows["VM"]) > 0 {
		distros = runningDistros(ctx)
	}
	items, err := docker.NewAuto().ListContainers(ctx, true, "")
	_, supported := s.eng.Sampler().Provider().(reversiblePriority)
	writeJSONResp(w, map[string]any{"Host": rows, "Distros": distros, "Docker": err == nil, "Projects": docker.GroupByCompose(items), "GPUs": ws.System.GPUs, "At": ws.System.Timestamp, "Supported": supported})
}
