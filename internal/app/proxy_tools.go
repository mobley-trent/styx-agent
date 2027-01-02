package app

import (
	"context"
	"errors"

	"github.com/mobley-trent/styx-agent/internal/agent"
	"github.com/mobley-trent/styx-agent/internal/containerlayer"
)

// This file is the harness's half of the proxy tools' wiring
// (docs/browser-and-proxy.md §4.6): the agent knows the three verbs and their
// contract through its ProxyCapture seam, and the app adapts the session's
// capture and its running interception proxy to that seam. Reading a capture
// never starts the session; replay goes through the already-running proxy.

// proxyToolsAdapter adapts the session manager to the agent's proxy seam.
type proxyToolsAdapter struct{ container *containerlayer.Manager }

// History implements agent.ProxyCapture. It reads the started session's
// capture and never creates one or starts the session.
func (a proxyToolsAdapter) History(filter string, limit int) ([]agent.ProxyExchange, error) {
	capture := a.capture()
	if capture == nil {
		return nil, agent.ErrProxyNotStarted
	}
	exchanges := capture.History(filter, limit)
	out := make([]agent.ProxyExchange, 0, len(exchanges))
	for _, ex := range exchanges {
		out = append(out, proxyExchangeView(ex))
	}
	return out, nil
}

// Exchange implements agent.ProxyCapture. It reads one redacted exchange from
// the started session's capture.
func (a proxyToolsAdapter) Exchange(id string) (agent.ProxyExchange, error) {
	capture := a.capture()
	if capture == nil {
		return agent.ProxyExchange{}, agent.ErrProxyNotStarted
	}
	ex, err := capture.Get(id)
	if err != nil {
		return agent.ProxyExchange{}, err
	}
	return proxyExchangeView(ex), nil
}

// Replay implements agent.ProxyCapture. It goes through the running session's
// proxy, which re-resolves the destination against the pinned set and records
// the replay with replay_of.
func (a proxyToolsAdapter) Replay(ctx context.Context, req agent.ProxyReplayRequest) (agent.ProxyReplayResult, error) {
	if a.container == nil {
		return agent.ProxyReplayResult{}, agent.ErrProxyNotStarted
	}
	result, err := a.container.Replay(ctx, containerlayer.ReplayRequest{
		ID:          req.ID,
		Method:      req.Method,
		URL:         req.URL,
		HeadersJSON: req.HeadersJSON,
		Body:        req.Body,
	})
	if err != nil {
		if errors.Is(err, containerlayer.ErrProxyNotStarted) {
			return agent.ProxyReplayResult{}, agent.ErrProxyNotStarted
		}
		return agent.ProxyReplayResult{}, err
	}
	return agent.ProxyReplayResult{
		Receipt:  result.Receipt.String(),
		Exchange: proxyExchangeView(result.Exchange),
	}, nil
}

// capture is the started session's capture, nil before the session starts and
// in safe mode where there is no capture to attribute exchanges to.
func (a proxyToolsAdapter) capture() *containerlayer.Capture {
	if a.container == nil {
		return nil
	}
	return a.container.Capture()
}

// proxyExchangeView converts one containerlayer exchange view into the
// agent-facing shape.
func proxyExchangeView(ex containerlayer.Exchange) agent.ProxyExchange {
	return agent.ProxyExchange{
		ID:              ex.ID,
		Time:            ex.Time,
		Method:          ex.Method,
		URL:             ex.URL,
		Host:            ex.Host,
		Scheme:          ex.Scheme,
		Status:          ex.Status,
		RequestHeaders:  proxyHeaderViews(ex.RequestHeaders),
		ResponseHeaders: proxyHeaderViews(ex.ResponseHeaders),
		RequestBody:     proxyBodyView(ex.RequestBody),
		ResponseBody:    proxyBodyView(ex.ResponseBody),
		DurationMS:      ex.DurationMS,
		Denied:          ex.Denied,
		Reason:          ex.Reason,
		Detail:          ex.Detail,
		ReplayOf:        ex.ReplayOf,
	}
}

// proxyHeaderViews converts captured headers to the agent-facing shape.
func proxyHeaderViews(headers []containerlayer.Header) []agent.ProxyHeader {
	if headers == nil {
		return nil
	}
	out := make([]agent.ProxyHeader, len(headers))
	for i, header := range headers {
		out[i] = agent.ProxyHeader{Name: header.Name, Value: header.Value}
	}
	return out
}

// proxyBodyView converts a captured body to the agent-facing shape.
func proxyBodyView(body containerlayer.Body) agent.ProxyBody {
	return agent.ProxyBody{
		Encoding: body.Encoding,
		Data:     body.Data,
		Size:     body.Size,
		SHA256:   body.SHA256,
		Elided:   body.Elided,
	}
}
