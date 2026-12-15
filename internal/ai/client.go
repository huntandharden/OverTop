package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
)

// Client executes masked diagnostic requests against local (Ollama / LM Studio)
// or cloud (OpenAI, Anthropic, Gemini) LLM endpoints with an offline heuristic fallback.
type Client struct {
	cfg     portable.AIConfig
	lang    string
	httpCli *http.Client
}

func NewClient(cfg portable.AIConfig, lang string) *Client {
	if lang == "" {
		lang = "tr"
	}
	return &Client{
		cfg:  cfg,
		lang: lang,
		httpCli: &http.Client{
			Timeout: 35 * time.Second,
		},
	}
}

func (c *Client) ExplainProcess(ctx context.Context, proc hal.ProcessSnapshot, ins *hal.ProcessInspection) (string, error) {
	sysPrompt, usrPrompt := BuildFencedProcessPrompt(proc, ins, c.cfg.MaskSensitive, c.lang)
	reply, err := c.complete(ctx, sysPrompt, usrPrompt)
	if err != nil {
		return offlineProcessFallback(proc, ins, c.lang, err), nil
	}
	return reply, nil
}

func (c *Client) AdviseSystem(
	ctx context.Context,
	ws *core.WorkspaceSnapshot,
	culprits []storage.SpikeCulprit,
	events []storage.GovernorEvent,
) (string, error) {
	if ws == nil || ws.System == nil {
		return "", fmt.Errorf("missing workspace snapshot")
	}
	sysPrompt, usrPrompt := BuildFencedSystemAdvicePrompt(ws, culprits, events, c.cfg.MaskSensitive, c.lang)
	reply, err := c.complete(ctx, sysPrompt, usrPrompt)
	if err != nil {
		return offlineSystemFallback(ws, culprits, c.lang, err), nil
	}
	return reply, nil
}

func (c *Client) complete(ctx context.Context, sysPrompt, usrPrompt string) (string, error) {
	provider := strings.ToLower(strings.TrimSpace(c.cfg.Provider))
	switch provider {
	case "", "ollama":
		return c.callOllama(ctx, sysPrompt, usrPrompt)
	case "openai", "lmstudio":
		return c.callOpenAICompat(ctx, sysPrompt, usrPrompt)
	case "anthropic":
		return c.callAnthropic(ctx, sysPrompt, usrPrompt)
	case "gemini":
		return c.callGemini(ctx, sysPrompt, usrPrompt)
	default:
		return "", fmt.Errorf("unsupported AI provider %q", provider)
	}
}

func (c *Client) callOllama(ctx context.Context, sysPrompt, usrPrompt string) (string, error) {
	ep := strings.TrimRight(c.cfg.Endpoint, "/")
	if ep == "" {
		ep = "http://127.0.0.1:11434"
	}
	model := c.cfg.Model
	if model == "" {
		model = "llama3.2"
	}
	body := map[string]any{
		"model":  model,
		"stream": false,
		"messages": []map[string]string{
			{"role": "system", "content": sysPrompt},
			{"role": "user", "content": usrPrompt},
		},
	}
	rawResp, err := c.postJSON(ctx, ep+"/api/chat", body, nil)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return "", err
	}
	if strings.TrimSpace(parsed.Message.Content) == "" {
		return "", fmt.Errorf("empty response from Ollama (%s)", model)
	}
	return strings.TrimSpace(parsed.Message.Content), nil
}

func (c *Client) callOpenAICompat(ctx context.Context, sysPrompt, usrPrompt string) (string, error) {
	ep := strings.TrimRight(c.cfg.Endpoint, "/")
	if ep == "" {
		ep = "https://api.openai.com"
	}
	model := c.cfg.Model
	if model == "" {
		model = "gpt-4o-mini"
	}
	headers := map[string]string{}
	if key := os.Getenv("OPENAI_API_KEY"); key != "" {
		headers["Authorization"] = "Bearer " + key
	}
	url := ep + "/v1/chat/completions"
	if strings.HasSuffix(ep, "/v1") {
		url = ep + "/chat/completions"
	}
	body := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": sysPrompt},
			{"role": "user", "content": usrPrompt},
		},
	}
	rawResp, err := c.postJSON(ctx, url, body, headers)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil || len(parsed.Choices) == 0 {
		return "", fmt.Errorf("unexpected OpenAI response")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}

func (c *Client) callAnthropic(ctx context.Context, sysPrompt, usrPrompt string) (string, error) {
	key := os.Getenv("ANTHROPIC_API_KEY")
	if key == "" {
		return "", fmt.Errorf("ANTHROPIC_API_KEY environment variable not set")
	}
	ep := strings.TrimRight(c.cfg.Endpoint, "/")
	if ep == "" || strings.Contains(ep, "11434") {
		ep = "https://api.anthropic.com"
	}
	model := c.cfg.Model
	if model == "" {
		model = "claude-haiku-5-5"
	}
	body := map[string]any{
		"model":      model,
		"max_tokens": 1024,
		"system":     sysPrompt,
		"messages": []map[string]string{
			{"role": "user", "content": usrPrompt},
		},
	}
	headers := map[string]string{
		"x-api-key":         key,
		"anthropic-version": "2023-06-01",
	}
	rawResp, err := c.postJSON(ctx, ep+"/v1/messages", body, headers)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil || len(parsed.Content) == 0 {
		return "", fmt.Errorf("unexpected Anthropic response")
	}
	return strings.TrimSpace(parsed.Content[0].Text), nil
}

func (c *Client) callGemini(ctx context.Context, sysPrompt, usrPrompt string) (string, error) {
	key := os.Getenv("GEMINI_API_KEY")
	if key == "" {
		return "", fmt.Errorf("GEMINI_API_KEY environment variable not set")
	}
	model := c.cfg.Model
	if model == "" {
		model = "gemini-2.5-flash"
	}
	url := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent", model)
	body := map[string]any{
		"systemInstruction": map[string]any{
			"parts": []map[string]string{{"text": sysPrompt}},
		},
		"contents": []map[string]any{
			{
				"role":  "user",
				"parts": []map[string]string{{"text": usrPrompt}},
			},
		},
	}
	rawResp, err := c.postJSON(ctx, url, body, map[string]string{"x-goog-api-key": key})
	if err != nil {
		return "", err
	}
	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil || len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("unexpected Gemini response")
	}
	return strings.TrimSpace(parsed.Candidates[0].Content.Parts[0].Text), nil
}

func (c *Client) postJSON(ctx context.Context, url string, payload any, headers map[string]string) ([]byte, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, url, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// offlineProcessFallback provides instant deterministic diagnostics even without internet or Ollama running.
func offlineProcessFallback(p hal.ProcessSnapshot, ins *hal.ProcessInspection, _ string, llmErr error) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("[Yerel Tanılama Motoru — LLM bağlantısı kurulamadı (%v)]\n\n", llmErr))
	b.WriteString(fmt.Sprintf("• Süreç: %s (PID %d, Uygulama: %s)\n", p.Name, p.PID, p.AppName))
	b.WriteString(fmt.Sprintf("• Kaynak Tüketimi: CPU %.1f%% | Bellek %.1f MiB | Thread: %d | Öncelik: %s | EcoModu: %v\n",
		p.CPUPercent, float64(p.WorkingSetBytes)/(1024*1024), p.ThreadCount, p.Priority, p.IsEcoMode))
	if p.IsProtected {
		b.WriteString("• Güvenlik Sınıfı: Kritik işletim sistemi bileşeni (OverTop Governor tarafından korunur, sonlandırılmamalıdır).\n")
	}
	if ins != nil && len(ins.WaitChains) > 0 {
		b.WriteString(fmt.Sprintf("• Blokaj / Wait Chain Analizi: %d adet bekleyen thread tespit edildi (%s).\n",
			len(ins.WaitChains), ins.WaitChains[0].Summary))
	}
	if !p.IsProtected && p.CPUPercent > 25.0 && !p.IsEcoMode {
		b.WriteString(fmt.Sprintf("• Öneri: Arka planda yüksek CPU tüketiyor. `otop eco %d on` veya `otop limit %d --cpu 20` ile dizginleyebilirsiniz.\n", p.PID, p.PID))
	} else if !p.IsProtected && p.WorkingSetBytes > 1024*1024*1024 {
		b.WriteString(fmt.Sprintf("• Öneri: Yüksek bellek ayak izi (>1 GiB). Arka plandaysa `otop trim %d` ile çalışma kümesini daraltabilirsiniz.\n", p.PID))
	} else {
		b.WriteString("• Değerlendirme: Süreç normal çalışma sınırları içinde görünüyor.\n")
	}
	return strings.TrimSpace(b.String())
}

func offlineSystemFallback(ws *core.WorkspaceSnapshot, culprits []storage.SpikeCulprit, _ string, llmErr error) string {
	sys := ws.System
	var b strings.Builder
	b.WriteString(fmt.Sprintf("[Yerel Sistem Danışmanı — LLM bağlantısı kurulamadı (%v)]\n\n", llmErr))
	b.WriteString(fmt.Sprintf("• Genel Durum: CPU %.1f%% (%d çekirdek) | RAM %.1f%% (Basınç: %s)\n",
		sys.CPUTotalPercent, len(sys.Cores), sys.Memory.UsedPercent, sys.Memory.PressureLevel))
	if len(ws.Apps) > 0 {
		top := ws.Apps[0]
		b.WriteString(fmt.Sprintf("• En Yoğun Uygulama Grubu: %s (%d süreç, CPU %.1f%%, RAM %.1f MiB)\n",
			top.AppName, top.ProcessCount, top.TotalCPUPercent, float64(top.TotalMemBytes)/(1024*1024)))
		if top.TotalCPUPercent > 30.0 {
			b.WriteString(fmt.Sprintf("  -> Öneri: `otop app-limit %q --cpu 25 --eco` komutuyla uygulama bütçesi tanımlayın.\n", top.AppName))
		}
	}
	if len(culprits) > 0 {
		c := culprits[0]
		b.WriteString(fmt.Sprintf("• Yakın Geçmiş Spike Sorumlusu: %s (PID %d, Tepe CPU %.1f%%)\n", c.Name, c.PID, c.CPUPercent))
	}
	if sys.Memory.UsedPercent > 80.0 {
		b.WriteString("• Bellek Önerisi: RAM kullanımı %80 üzerinde; Governor Memory Guard özelliğini `otop govern mode enforce` ile aktif tutun.\n")
	} else {
		b.WriteString("• Sonuç: Sistem kaynakları dengeli, acil darboğaz görünmüyor.\n")
	}
	return strings.TrimSpace(b.String())
}
