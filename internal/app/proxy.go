package app

import (
	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/containerlayer"
	"github.com/mobley-trent/styx-agent/internal/engagement"
	"github.com/mobley-trent/styx-agent/internal/policy"
)

// This file is the harness's half of the interception proxy's decisions
// (docs/browser-and-proxy.md §9): the container layer emits lifecycle, CA
// custody, and scope-denial events; the audit trail records them as decisions.
// Traffic is the capture's business, never the audit's.

// proxyAuditor implements containerlayer.Auditor over the session audit trail.
type proxyAuditor struct{ h *Harness }

// RecordProxyEvent implements containerlayer.Auditor. It writes one non-verdict
// entry: kind proxy, the event, mode and isolation, and the decision's content
// only. Nothing was allowed or denied by a lifecycle or CA event, so no verdict
// is invented for it (§7.5, §9).
func (a proxyAuditor) RecordProxyEvent(ev containerlayer.ProxyEvent) error {
	if a.h.audit == nil {
		return nil
	}
	return a.h.audit.Append(audit.Record{
		Kind:      audit.KindProxy,
		Event:     string(ev.Kind),
		Mode:      a.mode(),
		Isolation: audit.Isolation(ev.Isolation),
		Listener:  ev.Listener,
		Host:      ev.Host,
		Reason:    ev.Reason,
		Detail:    ev.Detail,
	})
}

// interception wires the engagement's interception proxy
// (docs/browser-and-proxy.md §4.4, §4.5): one CA per engagement, created on
// first use and reused for its life, and one capture per session. Safe mode
// returns nil — no pinned scope to enforce, nothing to attribute a capture to.
func (h *Harness) interception(eng *engagement.Engagement) (*containerlayer.InterceptionOptions, error) {
	if eng == nil {
		return nil, nil
	}
	ca, err := containerlayer.OpenCA(containerlayer.CAOptions{
		ProjectDir: h.WorkDir,
		Engagement: eng.Name(),
		Now:        h.now,
	})
	if err != nil {
		return nil, err
	}
	session := h.SessionID()
	if session == "" {
		session = "session"
	}
	return &containerlayer.InterceptionOptions{
		CA:         ca,
		CaptureDir: containerlayer.CapturePath(h.WorkDir, session),
		Now:        h.now,
	}, nil
}

// mode is the operating mode the decision was taken under.
func (a proxyAuditor) mode() audit.Mode {
	a.h.mu.Lock()
	defer a.h.mu.Unlock()
	if a.h.Mode == policy.ModeEngagement {
		return audit.ModeEngagement
	}
	return audit.ModeSafe
}
