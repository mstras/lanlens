// Package ai asks an LLM to identify a device (make, model, OS, software) from fingerprint evidence.
package ai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type Config struct {
	Provider string // gemini | openai | anthropic | ollama
	APIKey   string
	Model    string
	BaseURL  string
}

var defaultModels = map[string]string{
	"gemini": "gemini-3.5-flash-lite", "anthropic": "claude-haiku-5-5", "openai": "gpt-5-mini", "ollama": "qwen3:8b",
}

func (c Config) Enabled() bool { _, ok := defaultModels[c.Provider]; return ok }

func (c Config) ModelName() string {
	if c.Model != "" {
		return c.Model
	}
	return defaultModels[c.Provider]
}

type Result struct {
	Manufacturer  string   `json:"manufacturer"`
	Model         string   `json:"model"`
	DeviceType    string   `json:"device_type"`
	OS            string   `json:"os"`
	Software      string   `json:"software"`
	SuggestedName string   `json:"suggested_name"`
	Confidence    *float64 `json:"confidence"`
	Reasoning     string   `json:"reasoning"`
}

func system(types []string) string {
	return `You are an expert at identifying devices on home networks from network fingerprints.
You receive evidence gathered by a LAN scanner: MAC OUI vendor, hostnames, mDNS/Bonjour services and TXT records,
UPnP/SSDP descriptions, open ports with banners and HTTP banners.

Identify the device and answer with ONLY a JSON object with these keys:
  "manufacturer":  brand of the device (not the Wi-Fi chip maker when you can tell them apart), or null
  "model":         most specific model you can justify, e.g. "Roku Ultra (4800X)", "MacBook Pro 14-inch (M1 Pro, 2021)", or null
  "device_type":   one of ` + fmt.Sprint(types) + `
  "os":            operating system / platform, e.g. "iOS", "macOS", "Roku OS", "Linux (DSM)", or null
  "software":      versions or notable software observed, e.g. "Roku OS 12.5", "DSM 7.2, nginx", or null
  "suggested_name": short friendly label for a device list, e.g. "Roku Ultra", "Brother HL-L2350DW"
  "confidence":    0.0-1.0
  "reasoning":     1-2 sentences naming the specific evidence you relied on

Rules:
- Decode model identifiers you recognize (Apple model= like "MacBookPro18,3", Chromecast md=, printer ty=, HomeKit md=).
- Randomized/private MACs have no vendor; lean on mDNS and hostname instead.
- A Wi-Fi module vendor (Espressif, Murata, AzureWave, Realtek) usually means an IoT product from another brand.
- Never invent a precise model number the evidence does not support; prefer a broader model and lower confidence.
- Only include a person's name in suggested_name if it appears in the evidence.`
}

var httpc = &http.Client{Timeout: 90 * time.Second}

func post(url string, body any, hdr map[string]string) (map[string]any, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequest("POST", url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 300 {
		s := string(raw)
		if len(s) > 300 {
			s = s[:300]
		}
		return nil, fmt.Errorf("%d: %s", resp.StatusCode, s)
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

func dig(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[k]
		case int:
			a, ok := v.([]any)
			if !ok || k >= len(a) {
				return nil
			}
			v = a[k]
		}
	}
	return v
}

func (c Config) complete(sys, prompt string) (string, error) {
	switch c.Provider {
	case "gemini":
		r, err := post("https://generativelanguage.googleapis.com/v1beta/models/"+c.ModelName()+":generateContent",
			map[string]any{
				"systemInstruction": map[string]any{"parts": []any{map[string]string{"text": sys}}},
				"contents":          []any{map[string]any{"role": "user", "parts": []any{map[string]string{"text": prompt}}}},
				"generationConfig":  map[string]any{"responseMimeType": "application/json"},
			}, map[string]string{"x-goog-api-key": c.APIKey})
		if err != nil {
			return "", err
		}
		var sb strings.Builder
		parts, _ := dig(r, "candidates", 0, "content", "parts").([]any)
		for _, p := range parts {
			if t, ok := dig(p, "text").(string); ok {
				sb.WriteString(t)
			}
		}
		return sb.String(), nil
	case "anthropic":
		u := c.BaseURL
		if u == "" {
			u = "https://api.anthropic.com/v1/messages"
		}
		r, err := post(u, map[string]any{"model": c.ModelName(), "max_tokens": 800, "system": sys,
			"messages": []any{map[string]string{"role": "user", "content": prompt}}},
			map[string]string{"x-api-key": c.APIKey, "anthropic-version": "2023-06-01"})
		if err != nil {
			return "", err
		}
		var sb strings.Builder
		blocks, _ := r["content"].([]any)
		for _, b := range blocks {
			if t, ok := dig(b, "text").(string); ok {
				sb.WriteString(t)
			}
		}
		return sb.String(), nil
	default: // OpenAI-compatible: OpenAI, Ollama, OpenRouter, LM Studio…
		base := c.BaseURL
		if base == "" {
			base = "https://api.openai.com/v1"
			if c.Provider == "ollama" {
				base = "http://localhost:11434/v1"
			}
		}
		hdr := map[string]string{}
		if c.APIKey != "" {
			hdr["Authorization"] = "Bearer " + c.APIKey
		}
		r, err := post(strings.TrimRight(base, "/")+"/chat/completions", map[string]any{
			"model":           c.ModelName(),
			"messages":        []any{map[string]string{"role": "system", "content": sys}, map[string]string{"role": "user", "content": prompt}},
			"response_format": map[string]string{"type": "json_object"},
		}, hdr)
		if err != nil {
			return "", err
		}
		s, _ := dig(r, "choices", 0, "message", "content").(string)
		return s, nil
	}
}

var fence = regexp.MustCompile("(?m)^```(?:json)?|```$")

func Parse(text string) (Result, error) {
	var r Result
	text = strings.TrimSpace(fence.ReplaceAllString(strings.TrimSpace(text), ""))
	i, j := strings.Index(text, "{"), strings.LastIndex(text, "}")
	if i < 0 || j < i {
		return r, fmt.Errorf("no JSON in model reply: %.200s", text)
	}
	err := json.Unmarshal([]byte(text[i:j+1]), &r)
	return r, err
}

// Completer can be swapped in tests.
var Completer = func(c Config, sys, prompt string) (string, error) { return c.complete(sys, prompt) }

func (c Config) Identify(evidence map[string]any, types []string) (Result, error) {
	b, _ := json.MarshalIndent(evidence, "", " ")
	out, err := Completer(c, system(types), "Identify this device. Evidence:\n"+string(b))
	if err != nil {
		return Result{}, err
	}
	return Parse(out)
}
