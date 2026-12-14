package search

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	// APIKeyEnv is the only place the provider credential is read from
	// (docs/web-search-and-osint.md §3): never config.yaml, never STYX.md,
	// never a session file, never model context.
	APIKeyEnv = "EXA_API_KEY" //nolint:gosec // names the environment variable; it is not a credential.
	// ExaEndpoint is the compiled-in Exa search endpoint (§3). There is no
	// operator-supplied base URL in v1.3 (§12).
	ExaEndpoint = "https://api.exa.ai/search"
	// DefaultTimeout bounds one search request.
	DefaultTimeout = 15 * time.Second
	// DefaultMaxBytes caps the response body read. Anything larger is refused
	// rather than truncated into unparseable JSON.
	DefaultMaxBytes = 1 << 20
	// SearchType is the provider's low-cost search type (§3, §9): $4 per 1k
	// requests instead of the default `auto`'s $7. It returns the same
	// title / URL / highlight shape this client reads, from the provider's
	// cache, so a page with no cached copy is left out of the response.
	SearchType = "lite"
)

// Exa is the shipped search provider: Exa's search endpoint over plain HTTP,
// with no SDK and no retries (§3, §8). It is immutable after construction and
// safe for concurrent use.
type Exa struct {
	apiKey   string
	endpoint string
	client   *http.Client
	maxBytes int64
}

// NewExa builds the client over the given key. The key is held and never
// rendered: no error path echoes it.
func NewExa(apiKey string) *Exa {
	return &Exa{
		apiKey:   strings.TrimSpace(apiKey),
		endpoint: ExaEndpoint,
		client: &http.Client{
			Timeout: DefaultTimeout,
			// The endpoint is fixed: a redirect is a configuration surprise,
			// not a hops question (§3).
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("refusing to follow a redirect from the search endpoint")
			},
		},
		maxBytes: DefaultMaxBytes,
	}
}

// ExaFromEnv builds the client from the environment, reading EXA_API_KEY once
// (§3). A missing key is not a startup refusal: the first search fails with a
// message naming the variable (fail on demand).
func ExaFromEnv() *Exa { return NewExa(os.Getenv(APIKeyEnv)) }

// exaRequest is the provider's request body. `numResults` is the provider's
// own cap; `contents.highlights` asks for the excerpt text a snippet needs
// without fetching any page.
type exaRequest struct {
	Query      string      `json:"query"`
	Type       string      `json:"type"`
	NumResults int         `json:"numResults"`
	Contents   exaContents `json:"contents"`
}

type exaContents struct {
	Highlights bool `json:"highlights"`
}

// exaResponse is the subset of the provider's response the harness reads.
type exaResponse struct {
	Results []exaResult `json:"results"`
}

type exaResult struct {
	Title      string   `json:"title"`
	URL        string   `json:"url"`
	Text       string   `json:"text"`
	Highlights []string `json:"highlights"`
}

// snippet joins the provider's highlights into one excerpt, falling back to
// the page text when the provider returned none.
func (r exaResult) snippet() string {
	var parts []string
	for _, h := range r.Highlights {
		if t := strings.TrimSpace(h); t != "" {
			parts = append(parts, t)
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, " … ")
	}
	return strings.TrimSpace(r.Text)
}

// Search runs one query against the provider (§8 error mapping). It makes
// exactly one attempt: a rate limit or a server error is reported to the
// model, which can ask something else, rather than retried behind its back.
func (e *Exa) Search(ctx context.Context, query string, maxResults int) ([]Result, error) {
	if e.apiKey == "" {
		return nil, fmt.Errorf("%s is not set: export it with your search-provider key", APIKeyEnv)
	}
	if strings.TrimSpace(query) == "" {
		return nil, errors.New("search: the query is empty")
	}
	if maxResults < 1 {
		maxResults = 1
	}

	body, err := json.Marshal(exaRequest{
		Query:      query,
		Type:       SearchType,
		NumResults: maxResults,
		Contents:   exaContents{Highlights: true},
	})
	if err != nil {
		return nil, fmt.Errorf("search: encode request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("search: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", e.apiKey)

	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("search: %s: %w", e.endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("search: the provider rejected the API key (HTTP %d); check %s", resp.StatusCode, APIKeyEnv)
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, fmt.Errorf("search: the provider refused the request with HTTP %d: rate or plan limit reached; no retry was attempted", resp.StatusCode)
	case resp.StatusCode >= 500:
		return nil, fmt.Errorf("search: %s returned HTTP %d", e.endpoint, resp.StatusCode)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return nil, fmt.Errorf("search: %s returned HTTP %d", e.endpoint, resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, e.maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("search: read %s: %w", e.endpoint, err)
	}
	if int64(len(raw)) > e.maxBytes {
		return nil, fmt.Errorf("search: the response exceeded the %d-byte cap", e.maxBytes)
	}

	var decoded exaResponse
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, fmt.Errorf("search: malformed response from %s: %w", e.endpoint, err)
	}

	out := make([]Result, 0, len(decoded.Results))
	for _, r := range decoded.Results {
		out = append(out, Result{
			Title:   strings.TrimSpace(r.Title),
			URL:     strings.TrimSpace(r.URL),
			Snippet: r.snippet(),
		})
		if len(out) == maxResults {
			break
		}
	}
	return out, nil
}
