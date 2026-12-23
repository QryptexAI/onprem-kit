package aiclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Each vendor authenticates differently and puts the answer in a differently
// shaped envelope. Those are the details that get copied wrong between
// providers, so each one is pinned rather than assumed.
func TestEachProviderIsCalledItsOwnWay(t *testing.T) {
	for _, c := range []struct {
		provider   Provider
		wantPath   string
		wantHeader string
		wantValue  string
		reply      any
	}{
		{
			provider: Anthropic, wantPath: "/v1/messages",
			wantHeader: "X-Api-Key", wantValue: "k-123",
			reply: map[string]any{"content": []map[string]string{{"type": "text", "text": "ready"}}},
		},
		{
			provider: OpenAI, wantPath: "/v1/chat/completions",
			wantHeader: "Authorization", wantValue: "Bearer k-123",
			reply: map[string]any{"choices": []map[string]any{
				{"message": map[string]string{"content": "ready"}}}},
		},
		{
			provider: Gemini, wantPath: "/v1beta/models/m-1:generateContent",
			wantHeader: "X-Goog-Api-Key", wantValue: "k-123",
			reply: map[string]any{"candidates": []map[string]any{
				{"content": map[string]any{"parts": []map[string]string{{"text": "ready"}}}}}},
		},
	} {
		t.Run(string(c.provider), func(t *testing.T) {
			var gotPath, gotHeader, gotURL string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath, gotHeader, gotURL = r.URL.Path, r.Header.Get(c.wantHeader), r.URL.String()
				_ = json.NewEncoder(w).Encode(c.reply)
			}))
			defer srv.Close()

			cl, err := New(Config{Provider: c.provider, Model: "m-1", BaseURL: srv.URL, APIKey: "k-123"})
			if err != nil {
				t.Fatal(err)
			}
			if err := cl.Ping(context.Background()); err != nil {
				t.Fatalf("ping: %v", err)
			}
			if gotPath != c.wantPath {
				t.Errorf("path = %q, want %q", gotPath, c.wantPath)
			}
			if gotHeader != c.wantValue {
				t.Errorf("%s = %q, want %q", c.wantHeader, gotHeader, c.wantValue)
			}
			// The key must never travel in the URL. Gemini accepts it as a query
			// parameter, which is exactly why this is asserted: credentials in a
			// URL end up in proxy logs and error messages.
			if strings.Contains(gotURL, "k-123") {
				t.Errorf("the API key appeared in the URL: %s", gotURL)
			}
		})
	}
}

// A rejected key, an unreachable provider and a rate limit each need a different
// person to do a different thing. Collapsing them is how an operator re-enters a
// working key to fix a network problem.
func TestFailuresAreToldApart(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		want   error
	}{
		{"rejected key", http.StatusUnauthorized, ErrUnauthorised},
		{"forbidden", http.StatusForbidden, ErrUnauthorised},
		{"rate limited", http.StatusTooManyRequests, ErrRateLimited},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(`{"error":{"message":"nope"}}`))
			}))
			defer srv.Close()
			cl, _ := New(Config{Provider: Anthropic, BaseURL: srv.URL, APIKey: "k"})
			err := cl.Ping(context.Background())
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			// The provider's own words survive: "nope" is more use than "request
			// failed" when an admin is deciding what to change.
			if !strings.Contains(err.Error(), "nope") {
				t.Errorf("the provider's message was dropped: %v", err)
			}
		})
	}
}

func TestUnreachableIsNotACredentialProblem(t *testing.T) {
	// A port nothing is listening on.
	cl, _ := New(Config{Provider: OpenAI, BaseURL: "http://127.0.0.1:1", APIKey: "k"})
	err := cl.Ping(context.Background())
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("got %v, want ErrUnreachable", err)
	}
	if errors.Is(err, ErrUnauthorised) {
		t.Error("a network failure must not read as a rejected key")
	}
}

// A 200 carrying nothing usable is its own failure. "The provider answered and
// said nothing" sends someone somewhere different from "the provider refused".
func TestEmptyAnswerIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"content":[]}`))
	}))
	defer srv.Close()
	cl, _ := New(Config{Provider: Anthropic, BaseURL: srv.URL, APIKey: "k"})
	if err := cl.Ping(context.Background()); err == nil {
		t.Fatal("an empty response should not read as a working key")
	}
}

func TestNoKeyIsNotConfigured(t *testing.T) {
	if _, err := New(Config{Provider: Anthropic, APIKey: "  "}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("got %v, want ErrNotConfigured", err)
	}
}

func TestUnknownProviderRefusedAtConfigTime(t *testing.T) {
	if _, err := New(Config{Provider: "hal9000", APIKey: "k"}); err == nil {
		t.Fatal("an unknown provider should fail when configured, not when first used")
	}
}

func TestModelFallsBackToDefault(t *testing.T) {
	c := Config{Provider: Anthropic, Model: "   "}
	if got := c.EffectiveModel(); got != DefaultModel(Anthropic) {
		t.Errorf("blank model = %q, want the default %q", got, DefaultModel(Anthropic))
	}
	c.Model = "claude-custom"
	if got := c.EffectiveModel(); got != "claude-custom" {
		t.Errorf("a named model must win: got %q", got)
	}
}
