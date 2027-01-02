package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mobley-trent/styx-agent/internal/policy"
)

// ProxyHistoryLimit bounds how much of a long capture one proxy_history call
// returns: 0 asks for the default and anything above the maximum is capped
// (§4.6, §9).
const (
	proxyHistoryDefaultLimit = 50
	proxyHistoryMaxLimit     = 500
)

// Proxy tool names (§4.6).
const (
	// ProxyHistoryToolName lists recent captured exchanges.
	ProxyHistoryToolName = "proxy_history"
	// ProxyExchangeToolName reads one captured exchange in full.
	ProxyExchangeToolName = "proxy_exchange"
	// ProxyReplayToolName re-sends a captured exchange.
	ProxyReplayToolName = "proxy_replay"
)

// ErrProxyNotStarted is the named refusal for proxy tools before the
// interception proxy has started in this session (§4.6). No proxy tool starts
// the session.
var ErrProxyNotStarted = errors.New("the interception proxy has not started in this session")

// ProxyCapture is the seam the proxy tools read and replay through (§4.6).
// `agent` knows only this shape: the concrete capture and interception proxy
// live in internal/containerlayer, and a test substitutes a fake.
type ProxyCapture interface {
	// History returns redacted exchanges matching filter, newest first, at
	// most limit.
	History(filter string, limit int) ([]ProxyExchange, error)
	// Exchange returns one redacted exchange by id.
	Exchange(id string) (ProxyExchange, error)
	// Replay re-sends a captured exchange through the running proxy.
	Replay(ctx context.Context, req ProxyReplayRequest) (ProxyReplayResult, error)
}

// ProxyHeader is one redacted captured header field.
type ProxyHeader struct {
	Name  string
	Value string
}

// ProxyBody is one bounded captured body: base64 data, or elided size and
// digest.
type ProxyBody struct {
	Encoding string
	Data     string
	Size     int64
	SHA256   string
	Elided   bool
}

// ProxyExchange is the model-facing view of one captured exchange. Its values
// are already redacted by the capture; a tool renders it and never re-derives
// the bytes on disk (§3.6, §4.5).
type ProxyExchange struct {
	ID              string
	Time            time.Time
	Method          string
	URL             string
	Host            string
	Scheme          string
	Status          int
	RequestHeaders  []ProxyHeader
	ResponseHeaders []ProxyHeader
	RequestBody     ProxyBody
	ResponseBody    ProxyBody
	DurationMS      int64
	Denied          bool
	Reason          string
	Detail          string
	ReplayOf        string
}

// ProxyReplayRequest is one proxy_replay call: an empty field means "as
// captured".
type ProxyReplayRequest struct {
	ID          string
	Method      string
	URL         string
	HeadersJSON string
	Body        string
}

// ProxyReplayResult is the replay's receipt and the redacted exchange it
// produced.
type ProxyReplayResult struct {
	Receipt  string
	Exchange ProxyExchange
}

// The three schemas are strict: every property is declared and required, and
// additionalProperties is false (§4.6).
const (
	proxyHistorySchema = `{
  "type": "object",
  "properties": {
    "filter": {
      "type": "string",
      "description": "Glob over \"METHOD host path\" (for example \"GET app.acme.example /api/*\"); '*' matches any run of characters and '?' one character. Empty matches every exchange."
    },
    "limit": {
      "type": "integer",
      "description": "Maximum exchanges to return, newest first. 0 uses the default of 50; the maximum is 500."
    }
  },
  "required": ["filter", "limit"],
  "additionalProperties": false
}`

	proxyExchangeSchema = `{
  "type": "object",
  "properties": {
    "id": {
      "type": "string",
      "description": "Exchange id from proxy_history. An unknown id is refused by name."
    }
  },
  "required": ["id"],
  "additionalProperties": false
}`

	proxyReplaySchema = `{
  "type": "object",
  "properties": {
    "id": {
      "type": "string",
      "description": "Captured exchange id to re-send. An unknown or rotated-away id is refused by name."
    },
    "method": {
      "type": "string",
      "description": "HTTP method override. Empty re-sends the captured method."
    },
    "url": {
      "type": "string",
      "description": "Absolute http(s) destination for the replay. The host is checked against the engagement scope, and the proxy's pinned-set check runs on top."
    },
    "headers_json": {
      "type": "string",
      "description": "JSON object of header names to values, replacing the captured headers. Empty re-sends the captured headers. A header supplied here is model-invented and audited verbatim."
    },
    "body": {
      "type": "string",
      "description": "Request body override. Empty re-sends the captured body; a captured body the capture elided is refused rather than sent truncated."
    }
  },
  "required": ["id", "method", "url", "headers_json", "body"],
  "additionalProperties": false
}`
)

// ProxyToolNames are the three proxy verbs, in contract order.
func ProxyToolNames() []string {
	return []string{ProxyHistoryToolName, ProxyExchangeToolName, ProxyReplayToolName}
}

// ProxyTools builds the three §4.6 proxy tools over one capture seam. The
// harness registers them in both modes: the rule table decides (§6).
func ProxyTools(capture ProxyCapture) []Tool {
	return []Tool{
		ProxyHistoryTool(capture),
		ProxyExchangeTool(capture),
		ProxyReplayTool(capture),
	}
}

// ProxyHistoryTool is `proxy_history`: recent redacted exchanges, newest
// first. Before the proxy has started it returns an explicit empty result, not
// an error: no exchange can exist yet, and a read never starts the session.
func ProxyHistoryTool(capture ProxyCapture) Tool {
	return Tool{
		Name:        ProxyHistoryToolName,
		Description: "List recent captured HTTP exchanges, newest first. Filter is a glob over \"METHOD host path\" (empty lists all) and limit bounds the count. Headers and query values carrying credentials are redacted; no cookie, storage, or header secret is ever returned.",
		Parameters:  json.RawMessage(proxyHistorySchema),
		Handler: func(_ context.Context, args map[string]any) (string, error) {
			filter, err := stringArg(args, "filter")
			if err != nil {
				return "", fmt.Errorf("proxy_history: %w", err)
			}
			limit, err := intArg(args, "limit", proxyHistoryDefaultLimit, proxyHistoryMaxLimit)
			if err != nil {
				return "", fmt.Errorf("proxy_history: %w", err)
			}
			if capture == nil {
				return "", errors.New("proxy_history: no interception proxy is configured")
			}
			exchanges, err := capture.History(filter, limit)
			if errors.Is(err, ErrProxyNotStarted) {
				return "no capture exists in this session yet: the interception proxy has not started. It starts with the first container command or a replay.", nil
			}
			if err != nil {
				return "", fmt.Errorf("proxy_history: %w", err)
			}
			if len(exchanges) == 0 {
				if strings.TrimSpace(filter) == "" {
					return "no captured exchanges in this session yet.", nil
				}
				return fmt.Sprintf("no captured exchanges match %q.", filter), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%d exchange(s), newest first:\n", len(exchanges))
			for _, ex := range exchanges {
				fmt.Fprintf(&b, "%s  %s %s -> %d", ex.ID, ex.Method, ex.URL, ex.Status)
				if ex.DurationMS > 0 {
					fmt.Fprintf(&b, "  (%dms)", ex.DurationMS)
				}
				if ex.ReplayOf != "" {
					fmt.Fprintf(&b, "  replay_of=%s", ex.ReplayOf)
				}
				if ex.Denied {
					fmt.Fprintf(&b, "  denied=%s", ex.Reason)
				}
				b.WriteByte('\n')
			}
			return strings.TrimRight(b.String(), "\n"), nil
		},
	}
}

// ProxyExchangeTool is `proxy_exchange`: one exchange in full, as the
// redacted model-facing view. Before the proxy has started it is a named
// tool error — a different fact from an unknown id.
func ProxyExchangeTool(capture ProxyCapture) Tool {
	return Tool{
		Name:        ProxyExchangeToolName,
		Description: "Read one captured HTTP exchange in full: redacted request and response, headers, and the bounded body. An unknown id is a named error. Credential-bearing header and query values are redacted, never revealed.",
		Parameters:  json.RawMessage(proxyExchangeSchema),
		Handler: func(_ context.Context, args map[string]any) (string, error) {
			id, err := stringArg(args, "id")
			if err != nil {
				return "", fmt.Errorf("proxy_exchange: %w", err)
			}
			if strings.TrimSpace(id) == "" {
				return "", errors.New("proxy_exchange: id is required")
			}
			if capture == nil {
				return "", errors.New("proxy_exchange: no interception proxy is configured")
			}
			ex, err := capture.Exchange(id)
			if errors.Is(err, ErrProxyNotStarted) {
				return "", fmt.Errorf("proxy_exchange: %w; no exchange can exist before the capture does", ErrProxyNotStarted)
			}
			if err != nil {
				return "", fmt.Errorf("proxy_exchange: %w", err)
			}
			return renderProxyExchange(ex), nil
		},
	}
}

// ProxyReplayTool is `proxy_replay`: re-send a captured exchange through the
// running proxy, with empty overrides meaning "as captured". Its url is the
// call's scope target, exactly as web_fetch derives it; an empty or
// unparseable url declares no targets and is refused by the handler.
func ProxyReplayTool(capture ProxyCapture) Tool {
	return Tool{
		Name:        ProxyReplayToolName,
		Description: "Re-send a captured HTTP exchange through the session's interception proxy. Empty method, headers_json, or body re-sends the captured value; a captured body that was elided is refused rather than sent truncated. The url is checked against the engagement scope before the replay, and the receipt cites the capture segment.",
		Parameters:  json.RawMessage(proxyReplaySchema),
		Targets: func(args map[string]any) []policy.Target {
			raw, _ := args["url"].(string)
			host := urlHost(raw)
			if host == "" {
				return nil
			}
			return []policy.Target{{Addr: host}}
		},
		Handler: func(ctx context.Context, args map[string]any) (string, error) {
			id, err := stringArg(args, "id")
			if err != nil {
				return "", fmt.Errorf("proxy_replay: %w", err)
			}
			method, err := stringArg(args, "method")
			if err != nil {
				return "", fmt.Errorf("proxy_replay: %w", err)
			}
			rawURL, err := stringArg(args, "url")
			if err != nil {
				return "", fmt.Errorf("proxy_replay: %w", err)
			}
			headersJSON, err := stringArg(args, "headers_json")
			if err != nil {
				return "", fmt.Errorf("proxy_replay: %w", err)
			}
			body, err := stringArg(args, "body")
			if err != nil {
				return "", fmt.Errorf("proxy_replay: %w", err)
			}
			if strings.TrimSpace(id) == "" {
				return "", errors.New("proxy_replay: id is required")
			}
			if err := validateProxyReplayURL(rawURL); err != nil {
				return "", err
			}
			if capture == nil {
				return "", errors.New("proxy_replay: no interception proxy is configured")
			}
			result, err := capture.Replay(ctx, ProxyReplayRequest{
				ID:          id,
				Method:      method,
				URL:         rawURL,
				HeadersJSON: headersJSON,
				Body:        body,
			})
			if errors.Is(err, ErrProxyNotStarted) {
				return "", fmt.Errorf("proxy_replay: %w; start it with a container command", ErrProxyNotStarted)
			}
			if err != nil {
				return "", fmt.Errorf("proxy_replay: %w", err)
			}
			var b strings.Builder
			fmt.Fprintf(&b, "receipt: %s\n", result.Receipt)
			b.WriteString(renderProxyExchange(result.Exchange))
			return b.String(), nil
		},
	}
}

// validateProxyReplayURL refuses a replay whose destination cannot be
// scope-checked: an empty or unparseable url declares no targets, and the
// handler never resolves it as target-free (§4.6).
func validateProxyReplayURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return fmt.Errorf("proxy_replay: %q is not an absolute http(s) URL with a host", raw)
	}
	return nil
}

// renderProxyExchange renders one already-redacted exchange for the model: its
// identifiers, headers, and bounded bodies. A redacted value is rendered as the
// capture gave it and never reconstructed.
func renderProxyExchange(ex ProxyExchange) string {
	var b strings.Builder
	fmt.Fprintf(&b, "id: %s\n", ex.ID)
	if !ex.Time.IsZero() {
		fmt.Fprintf(&b, "time: %s\n", ex.Time.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "method: %s\n", ex.Method)
	fmt.Fprintf(&b, "url: %s\n", ex.URL)
	if ex.Host != "" {
		fmt.Fprintf(&b, "host: %s\n", ex.Host)
	}
	fmt.Fprintf(&b, "status: %d\n", ex.Status)
	if ex.DurationMS > 0 {
		fmt.Fprintf(&b, "duration_ms: %d\n", ex.DurationMS)
	}
	if ex.ReplayOf != "" {
		fmt.Fprintf(&b, "replay_of: %s\n", ex.ReplayOf)
	}
	if ex.Denied {
		fmt.Fprintf(&b, "denied: %s\n", ex.Reason)
		if ex.Detail != "" {
			fmt.Fprintf(&b, "detail: %s\n", ex.Detail)
		}
	}
	fmt.Fprintf(&b, "request_headers:\n%s\n", renderProxyHeaders(ex.RequestHeaders))
	fmt.Fprintf(&b, "request_body:\n%s\n", renderProxyBody(ex.RequestBody))
	fmt.Fprintf(&b, "response_headers:\n%s\n", renderProxyHeaders(ex.ResponseHeaders))
	fmt.Fprintf(&b, "response_body:\n%s", renderProxyBody(ex.ResponseBody))
	return b.String()
}

// renderProxyHeaders renders a header list, one field per line.
func renderProxyHeaders(headers []ProxyHeader) string {
	if len(headers) == 0 {
		return "  (none)"
	}
	var b strings.Builder
	for i, header := range headers {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "  %s: %s", header.Name, header.Value)
	}
	return b.String()
}

// renderProxyBody renders a captured body: its text when it is valid UTF-8, a
// base64 marker when it is binary, or its elided size and digest.
func renderProxyBody(body ProxyBody) string {
	if body.Elided {
		return fmt.Sprintf("(elided: %d bytes, sha256 %s)", body.Size, body.SHA256)
	}
	if body.Size == 0 && body.Data == "" {
		return "(empty)"
	}
	if body.Encoding == "base64" && body.Data != "" {
		data, err := base64.StdEncoding.DecodeString(body.Data)
		if err == nil {
			if utf8.Valid(data) {
				return string(data)
			}
			return "base64:" + body.Data
		}
	}
	if body.Data != "" {
		return body.Data
	}
	return "(empty)"
}
