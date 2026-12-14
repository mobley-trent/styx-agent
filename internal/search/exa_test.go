package search

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// stubExa points a client at a test server, as the compiled-in endpoint is
// fixed in production (docs/web-search-and-osint.md §3). No test reaches a
// live provider.
func stubExa(t *testing.T, handler http.HandlerFunc) *Exa {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c := NewExa("test-key")
	c.endpoint = srv.URL
	return c
}

func TestExaSearchDecodesResults(t *testing.T) {
	var gotReq exaRequest
	var gotKey, gotMethod string
	c := stubExa(t, func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("x-api-key")
		gotMethod = r.Method
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("request body is not JSON: %v", err)
		}
		_, _ = w.Write([]byte(`{"results":[
			{"title":"Advisory 2026-114","url":"https://vendor.example/a","highlights":["Affected builds before 8.2.1","CVE-2026-1114"]},
			{"title":"No highlights","url":"https://vendor.example/b","text":"plain  text"},
			{"title":"","url":"https://vendor.example/c"}
		]}`))
	})

	results, err := c.Search(context.Background(), "acme vpn cve", 3)
	if err != nil {
		t.Fatalf("Search() = %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotKey != "test-key" {
		t.Errorf("x-api-key = %q, want the configured key", gotKey)
	}
	if gotReq.Query != "acme vpn cve" || gotReq.NumResults != 3 || !gotReq.Contents.Highlights {
		t.Errorf("request = %+v, want the query, the cap, and highlights", gotReq)
	}
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3", len(results))
	}
	if results[0].Title != "Advisory 2026-114" || results[0].URL != "https://vendor.example/a" {
		t.Errorf("result[0] = %+v", results[0])
	}
	if want := "Affected builds before 8.2.1 … CVE-2026-1114"; results[0].Snippet != want {
		t.Errorf("snippet = %q, want %q", results[0].Snippet, want)
	}
	if want := "plain  text"; results[1].Snippet != want {
		t.Errorf("text fallback snippet = %q, want %q", results[1].Snippet, want)
	}
	if results[2].Snippet != "" {
		t.Errorf("absent snippet = %q, want empty", results[2].Snippet)
	}
}

// TestExaSearchAsksForLite checks the wire body, not the struct: the search type
// is what the operator is billed on (§9), and `lite` costs $4 per 1k where the
// provider's default `auto` costs $7.
func TestExaSearchAsksForLite(t *testing.T) {
	var raw map[string]any
	c := stubExa(t, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Errorf("request body is not JSON: %v", err)
		}
		_, _ = w.Write([]byte(`{"results":[]}`))
	})
	if _, err := c.Search(context.Background(), "q", 8); err != nil {
		t.Fatalf("Search() = %v", err)
	}
	if got, _ := raw["type"].(string); got != "lite" {
		t.Errorf("request type = %q, want \"lite\"", got)
	}
}

func TestExaSearchCapsResults(t *testing.T) {
	c := stubExa(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{"url":"https://a"},{"url":"https://b"},{"url":"https://c"}]}`))
	})
	results, err := c.Search(context.Background(), "q", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Errorf("results = %d, want the requested 2", len(results))
	}
}

func TestExaSearchZeroResultsIsSuccess(t *testing.T) {
	c := stubExa(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"results":[]}`))
	})
	results, err := c.Search(context.Background(), "q", 8)
	if err != nil {
		t.Fatalf("Search() = %v, want an empty result, not an error", err)
	}
	if len(results) != 0 {
		t.Errorf("results = %v, want none", results)
	}
}

func TestExaSearchErrorMapping(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{name: "unauthorized", status: http.StatusUnauthorized, body: "", wantErr: "rejected the API key"},
		{name: "forbidden", status: http.StatusForbidden, body: "", wantErr: "rejected the API key"},
		{name: "rate limited", status: http.StatusTooManyRequests, body: "", wantErr: "no retry was attempted"},
		{name: "server error", status: http.StatusBadGateway, body: "", wantErr: "HTTP 502"},
		{name: "malformed body", status: http.StatusOK, body: `{"results":`, wantErr: "malformed response"},
		{name: "empty body", status: http.StatusOK, body: ``, wantErr: "malformed response"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := stubExa(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			_, err := c.Search(context.Background(), "q", 8)
			if err == nil {
				t.Fatal("Search() = nil error, want a mapped error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), "test-key") {
				t.Errorf("error echoes the API key: %v", err)
			}
		})
	}
}

func TestExaSearchRefusesRedirect(t *testing.T) {
	c := stubExa(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		t.Error("the client followed a redirect")
		_, _ = w.Write([]byte(`{"results":[]}`))
	})
	_, err := c.Search(context.Background(), "q", 8)
	if err == nil {
		t.Fatal("Search() followed a redirect, want a refusal")
	}
}

func TestExaSearchCapsBody(t *testing.T) {
	c := stubExa(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"results":[` + strings.Repeat(" ", 4096) + `]}`))
	})
	c.maxBytes = 64
	_, err := c.Search(context.Background(), "q", 8)
	if err == nil {
		t.Fatal("Search() accepted a body past the cap, want a refusal")
	}
	if !strings.Contains(err.Error(), "cap") {
		t.Errorf("error = %v, want it to name the byte cap", err)
	}
}

func TestExaSearchWithoutKeyNamesTheVariable(t *testing.T) {
	c := NewExa("")
	_, err := c.Search(context.Background(), "q", 8)
	if err == nil {
		t.Fatal("Search() with no key = nil error, want a refusal naming the variable")
	}
	if !strings.Contains(err.Error(), APIKeyEnv) {
		t.Errorf("error = %v, want it to name %s", err, APIKeyEnv)
	}
}

func TestExaSearchRefusesEmptyQuery(t *testing.T) {
	c := stubExa(t, func(http.ResponseWriter, *http.Request) {
		t.Error("an empty query reached the provider")
	})
	if _, err := c.Search(context.Background(), "   ", 8); err == nil {
		t.Error("Search(empty) = nil error, want a refusal before the request")
	}
}
