package aiclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

// ListModels asks the provider which models this configuration can use.
//
// Cloud vendors list far more than chat models (embeddings, images, speech), so
// their lists are cut to chat models. A self-hosted server lists only what has
// been pulled onto it, which is exactly the useful answer. Any failure is
// returned as is: the caller falls back to StaticModels and shows why.
func (c *Client) ListModels(ctx context.Context) ([]string, error) {
	base := strings.TrimRight(c.cfg.BaseURL, "/")
	var url string
	hdr := map[string]string{}
	switch c.cfg.Provider {
	case Anthropic:
		if base == "" {
			base = "https://api.anthropic.com"
		}
		url = base + "/v1/models?limit=1000"
		hdr["x-api-key"] = c.cfg.APIKey
		hdr["anthropic-version"] = "2023-06-01"
	case OpenAI, SelfHosted:
		if base == "" {
			base = "https://api.openai.com"
		}
		if !strings.HasSuffix(base, "/v1") {
			base += "/v1"
		}
		url = base + "/models"
		if c.cfg.APIKey != "" {
			hdr["Authorization"] = "Bearer " + c.cfg.APIKey
		}
	case Gemini:
		if base == "" {
			base = "https://generativelanguage.googleapis.com"
		}
		url = base + "/v1beta/models?pageSize=1000"
		hdr["x-goog-api-key"] = c.cfg.APIKey
	default:
		return nil, fmt.Errorf("unknown AI provider %q", c.cfg.Provider)
	}

	// Short: an admin is waiting on the settings screen, and an air-gapped
	// install should fall back to the built-in list quickly, not after a minute.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer res.Body.Close()
	payload, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("%w: %s", ErrUnauthorised, firstMessage(payload))
	case res.StatusCode/100 != 2:
		return nil, fmt.Errorf("%s: %s", res.Status, firstMessage(payload))
	}
	models, err := parseModels(c.cfg.Provider, payload)
	if err != nil {
		return nil, err
	}
	if len(models) == 0 {
		if c.cfg.Provider == SelfHosted {
			return nil, fmt.Errorf("the server has no models yet (for Ollama: ollama pull %s)", DefaultModel(SelfHosted))
		}
		return nil, fmt.Errorf("the provider listed no models this key can chat with")
	}
	return models, nil
}

func parseModels(p Provider, payload []byte) ([]string, error) {
	var out []string
	switch p {
	case Anthropic:
		var r struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(payload, &r); err != nil {
			return nil, fmt.Errorf("unreadable model list: %v", err)
		}
		for _, m := range r.Data {
			if strings.HasPrefix(m.ID, "claude-") {
				out = append(out, m.ID)
			}
		}
		// Anthropic lists newest first; keep that order.
		return out, nil
	case OpenAI, SelfHosted:
		var r struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(payload, &r); err != nil {
			return nil, fmt.Errorf("unreadable model list: %v", err)
		}
		for _, m := range r.Data {
			if p == SelfHosted || openAIChatModel(m.ID) {
				out = append(out, m.ID)
			}
		}
		if p == SelfHosted {
			sort.Strings(out)
			return out, nil
		}
	case Gemini:
		var r struct {
			Models []struct {
				Name    string   `json:"name"`
				Methods []string `json:"supportedGenerationMethods"`
			} `json:"models"`
		}
		if err := json.Unmarshal(payload, &r); err != nil {
			return nil, fmt.Errorf("unreadable model list: %v", err)
		}
		for _, m := range r.Models {
			id := strings.TrimPrefix(m.Name, "models/")
			if strings.HasPrefix(id, "gemini-") && slices.Contains(m.Methods, "generateContent") {
				out = append(out, id)
			}
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out, nil
}

// openAIChatModel keeps the GPT and o-series chat models and drops the rest
// of what /v1/models returns: embeddings, audio, image, moderation.
func openAIChatModel(id string) bool {
	for _, skip := range []string{"embedding", "audio", "realtime", "tts", "transcribe", "image", "moderation", "search", "instruct"} {
		if strings.Contains(id, skip) {
			return false
		}
	}
	if strings.HasPrefix(id, "gpt-") || strings.HasPrefix(id, "chatgpt-") {
		return true
	}
	return len(id) > 1 && id[0] == 'o' && id[1] >= '1' && id[1] <= '9'
}
