// Package aiclient talks to the language models the products use for advisory
// features: QryptoScan's fix suggestions and CAMP's AI-assisted analytics.
//
// It knows how to reach a model and nothing about what the products ask it.
// Prompts, what may be sent, consent and pseudonymisation all belong to the
// caller, because only the caller knows what its data is.
//
// Four providers: the customer's own key for Anthropic, OpenAI or Gemini, or
// their own self-hosted server that speaks the OpenAI chat API (Ollama, vLLM,
// LM Studio). The self-hosted one is what an air-gapped site uses, and the only
// one where nothing leaves the customer's network.
//
// AI is OPTIONAL everywhere it is used. A deployment with no provider
// configured is a supported deployment, so nothing may depend on a call here
// succeeding.
package aiclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Provider is which kind of endpoint a configuration points at. The set is
// closed because each needs its own request shape, and an unknown name should
// fail when it is configured rather than the first time somebody asks.
type Provider string

const (
	Anthropic Provider = "anthropic"
	OpenAI    Provider = "openai"
	Gemini    Provider = "gemini"
	// SelfHosted is any server speaking the OpenAI chat API at BaseURL: Ollama,
	// vLLM, LM Studio. The key is optional, because most local servers have none.
	SelfHosted Provider = "selfhosted"
)

// Valid reports whether p is a provider this build knows how to call.
func (p Provider) Valid() bool {
	switch p {
	case Anthropic, OpenAI, Gemini, SelfHosted:
		return true
	}
	return false
}

// Providers is every provider, in the order admin screens show them.
func Providers() []Provider { return []Provider{Anthropic, OpenAI, Gemini, SelfHosted} }

// DefaultModel is the first of StaticModels: used when an admin has not named
// one, so a first-time setup can test a key without knowing a model string.
func DefaultModel(p Provider) string {
	if m := StaticModels(p); len(m) > 0 {
		return m[0]
	}
	return ""
}

// StaticModels is the built-in model list, the default first. It is what a
// model picker offers when the provider cannot be asked for its own list (an
// air-gapped install, a gateway that only passes chat calls, no key yet).
// Cloud IDs are from each provider's own documentation, checked 19 December
// 2026. The self-hosted list is the models we have tested on Ollama; a server
// can run any other, and pickers always allow typing one.
func StaticModels(p Provider) []string {
	switch p {
	case Anthropic:
		return []string{"claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5", "claude-fable-5-2"}
	case OpenAI:
		return []string{"gpt-6.2-sol", "gpt-6.3-astra", "gpt-6.1-terra", "gpt-6-luna"}
	case Gemini:
		return []string{"gemini-4-argon", "gemini-4-carbon", "gemini-4-neon", "gemini-3.5-flash-lite"}
	case SelfHosted:
		return []string{"qwen3:8b"}
	}
	return nil
}

// Errors a caller is expected to tell apart.
//
// ErrNotConfigured is an ordinary state and the UI says so without alarm.
// ErrUnauthorised means the key was rejected, which the admin must fix.
// ErrUnreachable is a network that is not answering, worth retrying.
// Collapsing these is how an operator ends up re-entering a working key to fix
// a DNS problem.
//
// ErrInputTooLong and ErrInputCut are about self-hosted servers, which drop
// whatever does not fit their context WITHOUT saying so (Ollama 0.40 keeps about
// half its context for the input and silently discards the rest). An answer
// built on a cut-off input reads fine and is wrong, so both are errors.
var (
	ErrNotConfigured = errors.New("no AI provider is configured")
	ErrUnauthorised  = errors.New("the AI provider rejected this API key")
	ErrUnreachable   = errors.New("the AI provider is not answering")
	ErrRateLimited   = errors.New("the AI provider is rate limiting this key")
	ErrInputTooLong  = errors.New("the request is too long for the model server's context")
	ErrInputCut      = errors.New("the model server cut the request short; raise its context length")
	ErrNotJSON       = errors.New("the model did not reply with valid JSON")
)

// Config is one provider as an admin configured it.
type Config struct {
	Provider Provider
	Model    string
	// BaseURL overrides the vendor's endpoint: an internal gateway or proxy,
	// which on-prem installations often need. Required for SelfHosted.
	BaseURL string
	APIKey  string
	Enabled bool
	// ContextTokens is the context length the self-hosted server runs with
	// (OLLAMA_CONTEXT_LENGTH for Ollama). Requests are checked against it before
	// they are sent. Zero means DefaultContextTokens. Ignored for cloud providers,
	// whose contexts are far larger than anything the products send.
	ContextTokens int
}

// DefaultContextTokens is assumed for a self-hosted server when the admin has
// not said. Deliberately not Ollama's own default (4096), which leaves too
// little for an estate summary: the admin guide tells them to start Ollama with
// OLLAMA_CONTEXT_LENGTH=16384 and this matches it.
const DefaultContextTokens = 16384

// EffectiveModel returns the configured model, or the provider's default.
func (c Config) EffectiveModel() string {
	if m := strings.TrimSpace(c.Model); m != "" {
		return m
	}
	return DefaultModel(c.Provider)
}

func (c Config) contextTokens() int {
	if c.ContextTokens > 0 {
		return c.ContextTokens
	}
	return DefaultContextTokens
}

// Client calls one provider.
type Client struct {
	cfg Config
	hc  *http.Client
}

// New builds a client for one provider.
//
// The timeout is generous: a cloud model writing a patch is slower than an
// ordinary API call, and a self-hosted model on modest hardware takes tens of
// seconds (qwen3:8b on an M4 Mac: about 30 s a call). Short enough that a wedged
// request cannot hold a screen open indefinitely.
func New(cfg Config) (*Client, error) {
	if !cfg.Provider.Valid() {
		return nil, fmt.Errorf("unknown AI provider %q", cfg.Provider)
	}
	if cfg.Provider == SelfHosted {
		if strings.TrimSpace(cfg.BaseURL) == "" {
			return nil, ErrNotConfigured
		}
	} else if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, ErrNotConfigured
	}
	return &Client{cfg: cfg, hc: &http.Client{Timeout: 180 * time.Second}}, nil
}

// Ping spends one trivial completion to prove the configuration works.
//
// A real call rather than a format check, because the only question worth
// answering on an admin screen is "will this work when I need it", and a key
// can be well-formed and revoked, or a server up with the model not pulled.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.Complete(ctx, Request{User: "Reply with the single word: ready", MaxTokens: 16})
	return err
}
