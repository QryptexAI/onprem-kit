package aiclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// Each vendor's list holds more than chat models; only those a suggestion can
// use come back, and the key goes in each vendor's own header.
func TestListModels_KeepsChatModelsOnly(t *testing.T) {
	cases := []struct {
		p      Provider
		header string
		body   string
		want   []string
	}{
		{Anthropic, "X-Api-Key",
			`{"data":[{"id":"claude-opus-5-5"},{"id":"claude-sonnet-5-5"}]}`,
			[]string{"claude-opus-5-5", "claude-sonnet-5-5"}},
		{OpenAI, "Authorization",
			`{"data":[{"id":"gpt-6.2-sol"},{"id":"text-embedding-3-large"},{"id":"o4-mini"},{"id":"gpt-image-2"},{"id":"whisper-1"}]}`,
			[]string{"o4-mini", "gpt-6.2-sol"}},
		{Gemini, "X-Goog-Api-Key",
			`{"models":[{"name":"models/gemini-4-argon","supportedGenerationMethods":["generateContent"]},{"name":"models/text-embedding-005","supportedGenerationMethods":["embedContent"]},{"name":"models/gemini-embedding-2","supportedGenerationMethods":["embedContent"]}]}`,
			[]string{"gemini-4-argon"}},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.Header.Get(c.header) == "" {
				t.Errorf("%s: %s with %s=%q", c.p, r.Method, c.header, r.Header.Get(c.header))
			}
			w.Write([]byte(c.body))
		}))
		cl, _ := New(Config{Provider: c.p, APIKey: "k", BaseURL: srv.URL})
		got, err := cl.ListModels(context.Background())
		srv.Close()
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, %v; want %v", c.p, got, err, c.want)
		}
	}
}

// An air-gapped install cannot reach the provider: the error says so, and the
// caller falls back to the built-in list.
func TestListModels_UnreachableAndRefused(t *testing.T) {
	cl, _ := New(Config{Provider: Anthropic, APIKey: "k", BaseURL: "http://127.0.0.1:1"})
	if _, err := cl.ListModels(context.Background()); !errors.Is(err, ErrUnreachable) {
		t.Errorf("unreachable: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":{"message":"invalid x-api-key"}}`))
	}))
	defer srv.Close()
	cl, _ = New(Config{Provider: Anthropic, APIKey: "k", BaseURL: srv.URL})
	if _, err := cl.ListModels(context.Background()); !errors.Is(err, ErrUnauthorised) {
		t.Errorf("refused: %v", err)
	}
}

func TestStaticModels_DefaultIsFirst(t *testing.T) {
	for _, p := range Providers() {
		m := StaticModels(p)
		if len(m) == 0 || DefaultModel(p) != m[0] {
			t.Errorf("%s: default %q, list %v", p, DefaultModel(p), m)
		}
	}
}
