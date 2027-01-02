package containerlayer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"sync"
)

// errNoRuntimeFactory is returned when a manager is asked to start without a
// way to build a runtime.
var errNoRuntimeFactory = errors.New("containerlayer: no container runtime factory configured")

// SessionInfo describes a started session, for the one-time surfacing the spec
// requires (§5.2, §9.5): the status bar reads Isolation, the stream shows the
// banner, the audit trail records the level.
type SessionInfo struct {
	// Isolation is the enforcement level the session established.
	Isolation Isolation
	// Degraded reports whether egress is harness-mediated rather than
	// enforced at the host edge.
	Degraded bool
	// ProxyURL is the fallback proxy's URL when degraded, else empty.
	ProxyURL string
	// Toolset is the manifest the image declared about itself, nil when it
	// declared none (docs/sandbox-image.md §9).
	Toolset []byte
}

// Manager lazily starts the session container on first exec and tears it down
// on Close. Lazy start keeps a plain safe-mode session from touching Docker
// until the model actually runs something, and lets the app surface the
// isolation level at exactly the moment it becomes real.
type Manager struct {
	opts ManagerOptions

	mu        sync.Mutex
	rt        Runtime
	session   *Session
	startErr  error
	isolation Isolation
	info      SessionInfo
}

// ManagerOptions configures a Manager.
type ManagerOptions struct {
	// RuntimeFactory builds the container runtime on first use. Required.
	RuntimeFactory func() (Runtime, error)
	// Image, Workspace, ContainerWorkspace, Allowed, Firewall, FirewallRunner,
	// and ProxyAddr are passed to the started session.
	Image string
	// Verifier, when set, runs before the image is pulled, and
	// CheckToolset, when set, judges the manifest the started image declares.
	Verifier           ImageVerifier
	CheckToolset       func(manifest []byte) error
	Workspace          string
	ContainerWorkspace string
	Allowed            []netip.Prefix
	Pins               []NamePin
	Firewall           Firewall
	FirewallRunner     Runner
	ProxyAddr          string
	DNSAddr            string
	// Interception makes the session's egress proxy the engagement's
	// interception proxy: CA trust in the container and a capture per session
	// (§4.2, §4.4). Nil runs the safe-mode tunnel.
	Interception *InterceptionOptions
	// Auditor records the proxy's decisions in the session's audit trail.
	Auditor Auditor
	// OnStart is called once after the session starts, so the app can surface
	// the isolation level (banner, status, audit).
	OnStart func(SessionInfo)
}

// NewManager builds a manager. It does not touch a runtime until first Start.
func NewManager(opts ManagerOptions) *Manager {
	return &Manager{opts: opts, isolation: IsolationUnavailable}
}

// Start brings the session up if it is not already running, and is idempotent.
// A failed start is cached, so a broken runtime is reported once, not retried
// on every exec. A start that ended on a context deadline or cancellation is
// not cached: such an error says nothing about the runtime's health, and a
// slow image pull that timed out may succeed on a later call once the image is
// local.
func (m *Manager) Start(ctx context.Context) (*Session, error) {
	// The lock spans the start so two concurrent execs cannot race into two
	// containers. The callback is invoked after unlocking, so it can read the
	// manager without deadlocking.
	m.mu.Lock()
	if m.session != nil {
		session := m.session
		m.mu.Unlock()
		return session, nil
	}
	if m.startErr != nil {
		err := m.startErr
		m.mu.Unlock()
		return nil, err
	}

	session, rt, err := m.start(ctx, m.opts)
	if err != nil {
		if !retryableStartError(err) {
			m.startErr = err
		}
		m.isolation = IsolationUnavailable
		m.mu.Unlock()
		if rt != nil {
			_ = rt.Close()
		}
		return nil, err
	}
	m.rt = rt
	m.session = session
	m.isolation = session.Isolation()
	m.info = SessionInfo{
		Isolation: session.Isolation(),
		Degraded:  session.Isolation() == IsolationDegraded,
		ProxyURL:  session.ProxyURL(),
		Toolset:   session.Toolset(),
	}
	info, onStart := m.info, m.opts.OnStart
	m.mu.Unlock()

	if onStart != nil {
		onStart(info)
	}
	return session, nil
}

// retryableStartError reports whether a failed start may succeed on a later
// attempt. A context that ended (deadline or cancellation) is not a verdict
// on the runtime or the session configuration, so it must not be cached.
func retryableStartError(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// start builds the runtime and session. It runs outside the manager's lock so
// a slow container start does not serialize unrelated reads.
func (m *Manager) start(ctx context.Context, opts ManagerOptions) (*Session, Runtime, error) {
	if opts.RuntimeFactory == nil {
		return nil, nil, errNoRuntimeFactory
	}
	rt, err := opts.RuntimeFactory()
	if err != nil {
		return nil, nil, err
	}
	session, err := StartSession(ctx, SessionOptions{
		Runtime:            rt,
		Image:              opts.Image,
		Verifier:           opts.Verifier,
		CheckToolset:       opts.CheckToolset,
		Name:               newSessionSeed(),
		Workspace:          opts.Workspace,
		ContainerWorkspace: opts.ContainerWorkspace,
		Allowed:            opts.Allowed,
		Pins:               opts.Pins,
		Firewall:           opts.Firewall,
		FirewallRunner:     opts.FirewallRunner,
		ProxyAddr:          opts.ProxyAddr,
		DNSAddr:            opts.DNSAddr,
		Interception:       opts.Interception,
		Auditor:            opts.Auditor,
	})
	if err != nil {
		return nil, rt, err
	}
	return session, rt, nil
}

// AddPins adds names to the session's authoritative resolver, starting the
// session's pin set before its first Start and adding to the running resolver
// afterwards. A name is only ever added for a destination the engagement pool
// already authorizes (docs/api-spec-targets.md §3.1).
func (m *Manager) AddPins(pins []NamePin) {
	if len(pins) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opts.Pins = append(m.opts.Pins, pins...)
	if m.session != nil {
		m.session.AddPins(pins)
	}
}

// Shell runs a shell command, starting the session if needed.
func (m *Manager) Shell(ctx context.Context, command string) (string, error) {
	session, err := m.Start(ctx)
	if err != nil {
		return "", err
	}
	return session.Shell(ctx, command)
}

// Code runs a code snippet, starting the session if needed.
func (m *Manager) Code(ctx context.Context, lang, code string) (string, error) {
	session, err := m.Start(ctx)
	if err != nil {
		return "", err
	}
	return session.Code(ctx, lang, code)
}

// Isolation is the current enforcement level. Before start it reports
// IsolationUnavailable; after a failed start it stays unavailable — never a
// silent "container".
func (m *Manager) Isolation() Isolation {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isolation
}

// ProxyURL is the session's egress proxy URL — what the container's proxy
// environment carries — empty before the session starts. While capture is on it
// is also the only destination the session firewall permits.
func (m *Manager) ProxyURL() string {
	m.mu.Lock()
	session := m.session
	m.mu.Unlock()
	if session == nil {
		return ""
	}
	return session.ProxyURL()
}

// Capture is the started session's capture stream, nil before start and in
// safe mode where there is nothing to attribute a capture to.
func (m *Manager) Capture() *Capture {
	m.mu.Lock()
	session := m.session
	m.mu.Unlock()
	if session == nil {
		return nil
	}
	return session.Capture()
}

// Replay re-sends a captured exchange through the running session's
// interception proxy (§4.6). It never starts the session: before the proxy
// starts there is no capture, so no id can exist, and a replay must not spend
// the container start on a call that cannot succeed.
func (m *Manager) Replay(ctx context.Context, req ReplayRequest) (ReplayResult, error) {
	m.mu.Lock()
	session := m.session
	m.mu.Unlock()
	if session == nil {
		return ReplayResult{}, ErrProxyNotStarted
	}
	return session.Replay(ctx, req)
}

// Info returns the started session's info, or an unavailable one before start.
func (m *Manager) Info() SessionInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.info
}

// Close tears the session and runtime down. It is idempotent.
func (m *Manager) Close() error {
	m.mu.Lock()
	session, rt := m.session, m.rt
	m.session, m.rt = nil, nil
	m.mu.Unlock()

	var errs []error
	if session != nil {
		if err := session.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if rt != nil {
		if err := rt.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// newSessionSeed returns a fresh unpredictable seed, so two sessions never
// share a network, bridge, table, or container name.
func newSessionSeed() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		// Fall back to a fixed marker; session names may collide but the
		// harness still refuses to run unenforced.
		return "styx-session"
	}
	return hex.EncodeToString(buf[:])
}
