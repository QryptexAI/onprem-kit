package aiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Request is one call: optional instructions, the user's text, and an
// optional JSON Schema the reply must match.
type Request struct {
	// System is the standing instruction ("answer only from the DATA block").
	// Sent in each provider's own system slot, not glued onto the user text.
	System string
	User   string
	// MaxTokens caps the reply. Zero means DefaultMaxTokens: sent as is, 0 is
	// refused by Anthropic and read by some OpenAI-compatible servers as "reply
	// with nothing".
	MaxTokens int
	// Schema, when set, asks for a JSON reply matching it. Servers that can
	// enforce a schema (OpenAI, Ollama, vLLM) are given it; every provider also
	// gets it in the instructions, as Ollama's own docs recommend, because
	// enforcement is not universal. Response.Text is then checked to be JSON.
	Schema map[string]any
}

// DefaultMaxTokens caps a reply when the request does not say.
const DefaultMaxTokens = 1024

// Response is the text and what it cost.
//
// The token counts come from the provider's own usage report and are what a
// monthly cap is charged against. Zero means the provider did not report.
type Response struct {
	Text         string
	InputTokens  int
	OutputTokens int
}

// Complete sends one request and returns the reply.
//
// The four providers differ in endpoint, auth header and envelope. They are
// switched on side by side rather than hidden in four files, because seeing
// them together is what makes the differences obvious, particularly that
// Anthropic authenticates with x-api-key and the others with a bearer token.
func (c *Client) Complete(ctx context.Context, r Request) (*Response, error) {
	if r.MaxTokens <= 0 {
		r.MaxTokens = DefaultMaxTokens
	}
	system := r.System
	if r.Schema != nil {
		s, err := json.Marshal(r.Schema)
		if err != nil {
			return nil, err
		}
		if system != "" {
			system += "\n\n"
		}
		system += "Reply with only a JSON object that matches this JSON Schema, and nothing else:\n" + string(s)
	}

	sent := len(system) + len(r.User)
	if c.cfg.Provider == SelfHosted {
		if est := estimateTokens(sent); est+r.MaxTokens > c.cfg.contextTokens()/2 {
			return nil, fmt.Errorf("%w: about %d tokens, and the server keeps about %d for the input (context %d)",
				ErrInputTooLong, est+r.MaxTokens, c.cfg.contextTokens()/2, c.cfg.contextTokens())
		}
	}

	url, hdr, body := c.envelope(system, r)
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}

	res, err := c.hc.Do(req)
	if err != nil {
		// Dial failure, DNS, TLS, timeout: all "not answering", and none of them
		// a reason to re-enter a working key.
		return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer res.Body.Close()
	// Capped: a provider having a bad day can return a very large error page.
	payload, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))

	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("%w: %s", ErrUnauthorised, firstMessage(payload))
	case res.StatusCode == http.StatusTooManyRequests:
		return nil, fmt.Errorf("%w: %s", ErrRateLimited, firstMessage(payload))
	case res.StatusCode/100 != 2:
		return nil, fmt.Errorf("%s: %s", res.Status, firstMessage(payload))
	}

	out, err := parseReply(c.cfg.Provider, payload)
	if err != nil {
		return nil, err
	}
	if c.cfg.Provider == SelfHosted && cut(out.InputTokens, sent, c.cfg.contextTokens()) {
		return nil, fmt.Errorf("%w (it read %d tokens of about %d)", ErrInputCut, out.InputTokens, estimateTokens(sent))
	}
	if strings.TrimSpace(out.Text) == "" {
		// A 200 carrying nothing usable: "the provider answered and said
		// nothing" sends an operator somewhere different from "it refused".
		return nil, errors.New("the provider returned an empty response")
	}
	if r.Schema != nil {
		js, ok := ExtractJSON(out.Text)
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrNotJSON, truncate(out.Text, 240))
		}
		out.Text = js
	}
	return out, nil
}

// envelope builds the URL, headers and body for one provider.
func (c *Client) envelope(system string, r Request) (string, map[string]string, any) {
	hdr := map[string]string{"Content-Type": "application/json"}
	base := strings.TrimRight(c.cfg.BaseURL, "/")
	model := c.cfg.EffectiveModel()

	switch c.cfg.Provider {
	case Anthropic:
		if base == "" {
			base = "https://api.anthropic.com"
		}
		hdr["x-api-key"] = c.cfg.APIKey
		hdr["anthropic-version"] = "2023-06-01"
		body := map[string]any{
			"model":      model,
			"max_tokens": r.MaxTokens,
			"messages":   []map[string]string{{"role": "user", "content": r.User}},
		}
		if system != "" {
			body["system"] = system
		}
		return base + "/v1/messages", hdr, body

	case Gemini:
		if base == "" {
			base = "https://generativelanguage.googleapis.com"
		}
		// Gemini names the model in the PATH and takes the key as a header. The
		// key can also go in a query string, which is why it is not done here:
		// credentials in a URL end up in proxy logs and error messages.
		hdr["x-goog-api-key"] = c.cfg.APIKey
		gen := map[string]any{"maxOutputTokens": r.MaxTokens}
		if r.Schema != nil {
			gen["responseMimeType"] = "application/json"
		}
		body := map[string]any{
			"contents":         []map[string]any{{"role": "user", "parts": []map[string]string{{"text": r.User}}}},
			"generationConfig": gen,
		}
		if system != "" {
			body["systemInstruction"] = map[string]any{"parts": []map[string]string{{"text": system}}}
		}
		return base + "/v1beta/models/" + model + ":generateContent", hdr, body

	default: // OpenAI and SelfHosted share the chat completions API.
		if base == "" {
			base = "https://api.openai.com"
		}
		if c.cfg.APIKey != "" {
			hdr["Authorization"] = "Bearer " + c.cfg.APIKey
		}
		var msgs []map[string]string
		if system != "" {
			msgs = append(msgs, map[string]string{"role": "system", "content": system})
		}
		msgs = append(msgs, map[string]string{"role": "user", "content": r.User})
		body := map[string]any{"model": model, "messages": msgs, "temperature": 0}
		// OpenAI replaced max_tokens with max_completion_tokens and its newer
		// models refuse the old name; local servers still read max_tokens.
		if c.cfg.Provider == OpenAI {
			body["max_completion_tokens"] = r.MaxTokens
		} else {
			body["max_tokens"] = r.MaxTokens
			// Reasoning models (qwen3, deepseek-r1) otherwise spend the whole
			// allowance on hidden "thinking" and return empty content: a ping with
			// 16 tokens came back blank from qwen3:8b on Ollama 0.40.25. "none"
			// turns it off there; the features built on this ask for answers from
			// records CAMP supplies, not for reasoning, and are much faster without.
			body["reasoning_effort"] = "none"
		}
		if r.Schema != nil {
			body["response_format"] = map[string]any{
				"type":        "json_schema",
				"json_schema": map[string]any{"name": "reply", "schema": r.Schema},
			}
		}
		// Ollama puts a "/v1" in the base URL people copy from its docs; accept
		// both forms rather than make the admin guess which one we want.
		if !strings.HasSuffix(base, "/v1") {
			base += "/v1"
		}
		return base + "/chat/completions", hdr, body
	}
}

// parseReply pulls the text and token counts out of whichever envelope the
// provider used.
func parseReply(p Provider, payload []byte) (*Response, error) {
	switch p {
	case Anthropic:
		var out struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			Usage struct {
				In  int `json:"input_tokens"`
				Out int `json:"output_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(payload, &out); err != nil {
			return nil, err
		}
		var b strings.Builder
		for _, c := range out.Content {
			if c.Type == "text" {
				b.WriteString(c.Text)
			}
		}
		return &Response{Text: b.String(), InputTokens: out.Usage.In, OutputTokens: out.Usage.Out}, nil

	case Gemini:
		var out struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
			Usage struct {
				In  int `json:"promptTokenCount"`
				Out int `json:"candidatesTokenCount"`
			} `json:"usageMetadata"`
		}
		if err := json.Unmarshal(payload, &out); err != nil {
			return nil, err
		}
		var b strings.Builder
		for _, cand := range out.Candidates {
			for _, part := range cand.Content.Parts {
				b.WriteString(part.Text)
			}
		}
		return &Response{Text: b.String(), InputTokens: out.Usage.In, OutputTokens: out.Usage.Out}, nil

	case OpenAI, SelfHosted:
		var out struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
			Usage struct {
				In  int `json:"prompt_tokens"`
				Out int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(payload, &out); err != nil {
			return nil, err
		}
		r := &Response{InputTokens: out.Usage.In, OutputTokens: out.Usage.Out}
		if len(out.Choices) > 0 {
			r.Text = out.Choices[0].Message.Content
		}
		return r, nil
	}
	return nil, fmt.Errorf("unknown AI provider %q", p)
}

// estimateTokens over-estimates on purpose, at 3 characters a token: JSON
// records tokenise densely, and refusing a request that would have fitted costs
// less than sending one that is silently cut.
func estimateTokens(chars int) int { return chars/3 + 1 }

// cut reports whether a self-hosted server read less than it was sent.
//
// Three signs, all seen with Ollama 0.40.25 on 23 Dec 2026, which keeps half
// its context for the input and drops the rest without a word: a 4096 context
// read 2050 tokens of a ~13,000-token prompt, a 16384 context read 8194.
//   - it read up to the half of the context the admin told us about;
//   - it read just over a power of two, the half of a context the admin did NOT
//     tell us about (contexts are set in powers of two in practice);
//   - it read fewer tokens than the text could possibly hold (a token is never
//     longer than about 6 characters of English or JSON).
//
// None is proof; each is far likelier than not, and a false alarm costs a
// retry while a missed cut costs a confident wrong answer.
func cut(read, sentChars, contextTokens int) bool {
	if read == 0 {
		return false // the server did not report; nothing to judge by
	}
	if read >= contextTokens/2-16 || read < sentChars/6 {
		return true
	}
	for half := 1024; half <= 1<<20; half *= 2 {
		if read >= half && read <= half+8 && sentChars/3 > half {
			return true
		}
	}
	return false
}

// ExtractJSON returns the JSON object in a reply, tolerating what models wrap
// around it: a ```json fence, a sentence before it, a reasoning block. It
// returns false if no parseable object is there.
func ExtractJSON(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if json.Valid([]byte(s)) && strings.HasPrefix(s, "{") {
		return s, true
	}
	// The outermost {...} span: models put prose before and after, never inside.
	i, j := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if i < 0 || j <= i {
		return "", false
	}
	if inner := s[i : j+1]; json.Valid([]byte(inner)) {
		return inner, true
	}
	return "", false
}

// firstMessage digs a readable reason out of an error body.
//
// Providers wrap it differently and all sometimes return HTML from a proxy
// rather than JSON. Truncated, because it ends up on an admin screen and in an
// audit record.
func firstMessage(payload []byte) string {
	var probe struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
	}
	if err := json.Unmarshal(payload, &probe); err == nil {
		var nested struct {
			Message string `json:"message"`
			Status  string `json:"status"`
		}
		var flat string
		if json.Unmarshal(probe.Error, &nested) != nil {
			_ = json.Unmarshal(probe.Error, &flat) // Ollama: {"error": "model not found"}
		}
		for _, s := range []string{nested.Message, flat, probe.Message, nested.Status} {
			if t := strings.TrimSpace(s); t != "" {
				return truncate(t, 240)
			}
		}
	}
	return truncate(strings.TrimSpace(string(payload)), 240)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
