package containerlayer

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/mobley-trent/styx-agent/internal/sandbox"
)

// Default constant container settings (§5.1, §5.2). The harness ships a
// verified default image — pinned by digest, signed by the sandbox workflow,
// and checked before it is pulled (docs/sandbox-image.md) — and the operator
// may pin another.
const (
	// DefaultImage is the pinned sandbox image: a digest reference, never a
	// tag, because a tag is a name the harness must not resolve
	// (docs/sandbox-image.md §5, ADR-0011).
	DefaultImage = sandbox.ImageRef
	// DefaultContainerWorkspace is where the project is mounted.
	DefaultContainerWorkspace = "/workspace"
	// DefaultKeepAlive keeps the session container running as an exec target.
	DefaultKeepAlive = "sleep infinity"
)

// ImageVerifier verifies a session image against the trust the harness ships,
// and must run before the image is pulled: unverified bytes are never
// downloaded into the daemon (docs/sandbox-image.md §6.1). The container layer
// only knows that such a decision exists — the harness wires the mechanism.
type ImageVerifier interface {
	// VerifyImage returns nil only when the image at ref is trusted. A non-nil
	// error means the session must not start.
	VerifyImage(ctx context.Context, ref string) error
}

// SessionOptions configures one per-session container (§5.2).
type SessionOptions struct {
	// Runtime is the container engine. Required.
	Runtime Runtime
	// Image is the session image; empty means DefaultImage.
	Image string
	// Verifier, when set, runs before the image is pulled. Nil means the
	// caller has already established trust (tests, and a pinned local image).
	Verifier ImageVerifier
	// CheckToolset, when set, is handed the image's toolset manifest once,
	// after the container starts. A non-nil error refuses the session: a
	// manifest that disagrees with the binary means the prompt would describe
	// tools that are not there (docs/sandbox-image.md §6.3, §9).
	CheckToolset func(manifest []byte) error
	// Name seeds the session's container, network, bridge, and table names.
	// It must be unique per session. Required.
	Name string
	// Workspace is the host directory mounted into the container, at
	// ContainerWorkspace.
	Workspace string
	// ContainerWorkspace is the in-container mount point; empty means
	// DefaultContainerWorkspace.
	ContainerWorkspace string
	// Allowed is the pinned egress set: the engagement's pins and prefixes
	// plus the run's own endpoints.
	Allowed []netip.Prefix
	// Firewall programs the host edge. Nil means detect one; tests inject a
	// fake.
	Firewall Firewall
	// FirewallRunner is the command seam detection uses when Firewall is nil.
	// Nil means the real command runner.
	FirewallRunner Runner
	// ProxyAddr optionally pins the fallback proxy's listen address; empty
	// binds the session gateway on an ephemeral port.
	ProxyAddr string
	// Pins are the engagement's authorized names and their load-time
	// addresses, served by the harness's authoritative resolver.
	Pins []NamePin
	// DNSAddr optionally pins the resolver's listen address; empty binds the
	// session gateway on port 53.
	DNSAddr string
	// Interception makes the session's egress proxy the engagement's
	// interception proxy (§4.2, §4.4): the CA is bound into the container and
	// installed at start, and every exchange is captured. Nil keeps the
	// safe-mode shape: a plain tunnel with no capture.
	Interception *InterceptionOptions
	// Auditor records the proxy's decisions — lifecycle, CA custody, and
	// scope denials — in the session's audit trail. Nil records nothing.
	Auditor Auditor
}

// Session is one running per-session container plus its egress enforcement: a
// host-edge allowlist when the firewall is programmable, or an internal
// network with the harness's egress proxy when it is not. It implements the
// agent's executor seam (Shell/Code), so the exec tools depend on behavior
// without this package leaking into agent.
type Session struct {
	rt Runtime

	containerID string
	networkID   string
	bridge      string
	spec        EgressSpec
	firewall    Firewall
	proxy       *EgressProxy
	capture     *Capture
	auditor     Auditor
	dns         *DNSServer
	dnsIP       string
	isolation   Isolation
	workspace   string
	keepAlive   string
	// toolset is the image's toolset manifest, read once after start. Empty
	// means the image declares none, and the toolset is unknown.
	toolset []byte

	mu     sync.Mutex
	closed bool
}

// StartSession brings up the session container and its egress path. Its
// listener is the session's egress proxy in both modes (§4.2): a plain tunnel
// in safe mode, and with Interception the engagement's MITM, capture, and
// container CA trust. It never returns a session whose isolation is silently
// unenforced: if the firewall cannot be programmed it falls back to degraded
// isolation (an internal network plus the harness proxy), and if that cannot
// be established either it refuses.
func StartSession(ctx context.Context, opts SessionOptions) (*Session, error) {
	if opts.Runtime == nil {
		return nil, errors.New("containerlayer: session options need a runtime")
	}
	if strings.TrimSpace(opts.Name) == "" {
		return nil, errors.New("containerlayer: session options need a name")
	}
	if err := opts.Runtime.Available(ctx); err != nil {
		return nil, err
	}

	image := opts.Image
	if strings.TrimSpace(image) == "" {
		image = DefaultImage
	}
	workspace := opts.ContainerWorkspace
	if strings.TrimSpace(workspace) == "" {
		workspace = DefaultContainerWorkspace
	}

	// Verify before pulling, and pull only once verification passed: a session
	// never downloads bytes it has not decided to trust, and never starts on an
	// image it cannot vouch for (docs/sandbox-image.md §6.1).
	if opts.Verifier != nil {
		if err := opts.Verifier.VerifyImage(ctx, image); err != nil {
			return nil, err
		}
	}

	// Make the image available before touching the network or the firewall: a
	// fresh host has no session image, and failing after programming rules and
	// a network would mean tearing all of it back down. Runtimes that manage no
	// images (fakes) skip this.
	if ensurer, ok := opts.Runtime.(ImageEnsurer); ok {
		if err := ensurer.EnsureImage(ctx, image); err != nil {
			return nil, err
		}
	}

	id := sessionID(opts.Name)
	bridge := bridgeName(id)
	subnet, gateway := sessionSubnet(id)
	spec := EgressSpec{Bridge: bridge, Allowed: opts.Allowed}

	s := &Session{rt: opts.Runtime, bridge: bridge, spec: spec, workspace: workspace, keepAlive: DefaultKeepAlive, auditor: opts.Auditor}

	// The capture opens before anything else: an engagement whose evidence
	// cannot be written is refused before a network, a listener, or a
	// container exists (§8).
	if err := s.openCapture(opts); err != nil {
		return nil, s.fail(err)
	}

	// Try enforced isolation first: an external bridge with the allowlist
	// programmed at the host edge.
	fw := opts.Firewall
	if fw == nil {
		runner := opts.FirewallRunner
		if runner == nil {
			runner = CommandRunner{}
		}
		detected, err := DetectFirewall(ctx, runner)
		if err != nil {
			// No backend: degrade visibly rather than run unenforced.
			return s.startDegraded(ctx, opts, image, workspace, subnet, gateway, err)
		}
		fw = detected
	}

	networkID, err := opts.Runtime.CreateNetwork(ctx, NetworkRequest{
		Name: "styx-net-" + id, Bridge: bridge, Subnet: subnet, Gateway: gateway,
	})
	if err != nil {
		return nil, s.fail(err)
	}
	s.networkID = networkID

	// The proxy listens on the gateway the container dials. Its listener opens
	// before the rules because while capture is on the rules are about it, but
	// its start is announced only once the enforcement level is settled (§9).
	proxy, err := s.newProxy(opts, gateway, IsolationContainer)
	if err != nil {
		return nil, s.fail(err)
	}
	if err := proxy.prepare(); err != nil {
		return nil, s.fail(err)
	}
	s.proxy = proxy

	applySpec := spec
	if opts.Interception != nil {
		allowed, err := captureOnlyAllowlist(s.proxy.URL())
		if err != nil {
			return nil, s.fail(err)
		}
		applySpec.Allowed = allowed
	}

	if err := fw.Apply(ctx, applySpec); err != nil {
		// The rules did not take: remove whatever a half-programmed backend
		// left, tear the network back down, and degrade — never leave a
		// container running on an unenforced bridge or a stray rule set.
		_ = fw.Remove(ctx, applySpec)
		_ = opts.Runtime.RemoveNetwork(ctx, networkID)
		s.networkID = ""
		return s.startDegraded(ctx, opts, image, workspace, subnet, gateway, err)
	}
	s.firewall = fw
	s.isolation = IsolationContainer
	if err := s.proxy.serve(EventProxyStart); err != nil {
		return nil, s.fail(err)
	}
	s.startDNS(opts, gateway)

	if err := s.startContainer(ctx, opts, image, workspace); err != nil {
		return nil, s.fail(err)
	}
	if err := s.trustCA(ctx, opts); err != nil {
		return nil, s.fail(err)
	}
	if err := s.discoverToolset(ctx, opts); err != nil {
		return nil, s.fail(err)
	}
	return s, nil
}

// startDegraded falls back to the internal-network + egress-proxy path (§5.2).
// The container gets no external route; the proxy is its only way out and
// forwards only to pinned addresses. If any step fails, StartSession refuses.
func (s *Session) startDegraded(ctx context.Context, opts SessionOptions, image, workspace, subnet, gateway string, cause error) (*Session, error) {
	networkID, err := opts.Runtime.CreateNetwork(ctx, NetworkRequest{
		Name: "styx-net-" + sessionID(opts.Name), Bridge: s.bridge,
		Internal: true, Subnet: subnet, Gateway: gateway,
	})
	if err != nil {
		return nil, s.fail(fmt.Errorf("containerlayer: degraded isolation unavailable (firewall: %w): %w", cause, err))
	}
	s.networkID = networkID

	// A listener bound to the enforced network's gateway does not survive the
	// network it belonged to, so degrading starts a fresh one on this one.
	if s.proxy != nil {
		_ = s.proxy.Close()
		s.proxy = nil
	}
	s.isolation = IsolationDegraded
	if err := s.startProxy(opts, gateway, IsolationDegraded); err != nil {
		return nil, s.fail(fmt.Errorf("containerlayer: degraded isolation unavailable: %w", err))
	}
	s.startDNS(opts, gateway)

	// Inside the internal network the gateway is the container's route to the
	// proxy; the proxy URL is what the exec tools' clients dial.
	if err := s.startContainer(ctx, opts, image, workspace); err != nil {
		return nil, s.fail(err)
	}
	if err := s.trustCA(ctx, opts); err != nil {
		return nil, s.fail(err)
	}
	if err := s.discoverToolset(ctx, opts); err != nil {
		return nil, s.fail(err)
	}
	return s, nil
}

// openCapture opens the session's capture stream, which the interception proxy
// writes and teardown flushes (§4.5). Safe mode keeps none: there is nothing to
// attribute a capture to.
func (s *Session) openCapture(opts SessionOptions) error {
	if opts.Interception == nil {
		return nil
	}
	if opts.Interception.CA == nil {
		return errors.New("containerlayer: interception needs the engagement's CA")
	}
	capture, err := OpenCapture(CaptureOptions{Dir: opts.Interception.CaptureDir, Now: opts.Interception.Now})
	if err != nil {
		return err
	}
	s.capture = capture
	return nil
}

// startProxy starts the session's single egress proxy: the engagement's
// interception proxy when interception is configured, a plain tunnel
// otherwise. Either way the session owns its lifetime — no listener outlives
// it (§7).
func (s *Session) startProxy(opts SessionOptions, gateway string, isolation Isolation) error {
	proxy, err := s.newProxy(opts, gateway, isolation)
	if err != nil {
		return err
	}
	if err := proxy.Start(); err != nil {
		return err
	}
	s.proxy = proxy
	return nil
}

// newProxy builds a proxy stamped with the session's enforcement level, so
// every proxy decision carries the level it executed under (§9).
func (s *Session) newProxy(opts SessionOptions, gateway string, isolation Isolation) (*EgressProxy, error) {
	proxyOpts := EgressProxyOptions{
		Addr:      proxyListenAddr(opts.ProxyAddr, gateway),
		Check:     prefixChecker(s.spec.Allowed),
		Auditor:   s.auditor,
		Isolation: isolation,
	}
	if opts.Interception != nil {
		if s.capture == nil {
			return nil, errInterceptionWithoutCapture
		}
		proxyOpts.Intercept = &InterceptOptions{
			CA:          opts.Interception.CA,
			Capture:     s.capture,
			UpstreamTLS: opts.Interception.UpstreamTLS,
			Now:         opts.Interception.Now,
		}
	}
	return NewEgressProxy(proxyOpts)
}

// discoverToolset reads the image's own declaration of what it carries: one
// `cat` after the container starts, never a probe per tool and never a guess
// (docs/sandbox-image.md §9). An image that ships no manifest — or one the
// runtime cannot read — is "toolset unknown", which is not a failure: the
// session runs and the prompt says what the harness actually knows. A manifest
// that is present and contradicts the harness (CheckToolset) does refuse.
func (s *Session) discoverToolset(ctx context.Context, opts SessionOptions) error {
	res, err := s.rt.Exec(ctx, s.containerID, ExecRequest{Cmd: []string{"cat", sandbox.ToolsetPath}})
	if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
		return nil
	}
	manifest := []byte(res.Stdout)
	if opts.CheckToolset != nil {
		if err := opts.CheckToolset(manifest); err != nil {
			return err
		}
	}
	s.toolset = manifest
	return nil
}

// startContainer creates and starts the session container on the selected
// network. It is shared by the enforced and degraded paths; only the network
// differs. The proxy environment and the read-only CA mount are the same in
// both (§4.2, §4.4).
func (s *Session) startContainer(ctx context.Context, opts SessionOptions, image, workspace string) error {
	var binds []string
	if strings.TrimSpace(opts.Workspace) != "" {
		binds = append(binds, opts.Workspace+":"+workspace)
	}
	var env []string
	if s.proxy != nil {
		env = proxyEnvironment(s.proxy.URL())
	}
	if opts.Interception != nil {
		// The certificate only: the CA's key never leaves the host (§4.4).
		binds = append(binds, caBind(opts.Interception.CA.CertPath()))
	}
	spec := ContainerSpec{
		Image:      image,
		Name:       "styx-session-" + sessionID(opts.Name),
		NetworkID:  s.networkID,
		Cmd:        []string{"sh", "-c", s.keepAlive},
		Env:        env,
		Binds:      binds,
		DNS:        s.dnsServers(),
		WorkingDir: workspace,
	}
	id, err := s.rt.CreateContainer(ctx, spec)
	if err != nil {
		return err
	}
	s.containerID = id
	if err := s.rt.StartContainer(ctx, id); err != nil {
		return err
	}
	return nil
}

// fail tears the session down and returns err, so a half-built session never
// leaks a network, proxy, or container.
func (s *Session) fail(err error) error {
	_ = s.Close()
	return err
}

// Isolation is the enforcement level this session established.
func (s *Session) Isolation() Isolation { return s.isolation }

// Bridge is the host interface the session's egress rules scope to.
func (s *Session) Bridge() string { return s.bridge }

// NetworkID is the session network's identifier.
func (s *Session) NetworkID() string { return s.networkID }

// ContainerID is the session container's identifier.
func (s *Session) ContainerID() string { return s.containerID }

// Toolset is the toolset manifest the image declared, nil when it declared
// none. It is read once, after the container starts.
func (s *Session) Toolset() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.toolset...)
}

// ProxyURL is the session's egress proxy URL: the container's proxy
// environment and, while capture is on, the only destination the firewall
// permits. Empty only before the proxy starts.
func (s *Session) ProxyURL() string {
	if s.proxy == nil {
		return ""
	}
	return s.proxy.URL()
}

// Capture is the session's capture stream, nil in safe mode.
func (s *Session) Capture() *Capture { return s.capture }

// Replay re-sends a captured exchange through the session's running
// interception proxy (§4.6). It needs that started session and never starts
// one: before the proxy starts there is no capture, so no id can exist.
func (s *Session) Replay(ctx context.Context, req ReplayRequest) (ReplayResult, error) {
	s.mu.Lock()
	proxy, capture, closed := s.proxy, s.capture, s.closed
	s.mu.Unlock()
	if closed || proxy == nil || capture == nil {
		return ReplayResult{}, ErrProxyNotStarted
	}
	return proxy.Replay(ctx, req)
}

// DNSAddr is the harness resolver's address, empty when it is not running.
func (s *Session) DNSAddr() string {
	if s.dns == nil {
		return ""
	}
	return s.dns.Addr()
}

// AddPins adds names to the session's authoritative resolver. A declared API
// server is resolved once, at load, and pinned for the session exactly as an
// engagement hostname is (docs/api-spec-targets.md §3.1); its addresses were
// already checked against the engagement pool, so the egress rules that
// programmed from that pool permit them.
func (s *Session) AddPins(pins []NamePin) {
	if s.dns == nil || len(pins) == 0 {
		return
	}
	s.dns.AddPins(pins)
}

// startDNS brings up the harness's authoritative resolver (§5.2). It is
// best-effort: the resolver is a resolution guarantee, not the egress
// boundary, so a host that cannot bind it (an unprivileged port) still runs,
// just without name resolution inside the container.
func (s *Session) startDNS(opts SessionOptions, gateway string) {
	server, err := NewDNSServer(DNSServerOptions{
		Addr: dnsListenAddr(opts.DNSAddr, gateway),
		Pins: opts.Pins,
	})
	if err != nil {
		return
	}
	if err := server.Start(); err != nil {
		return
	}
	s.dns = server
	s.dnsIP = gateway
}

// dnsServers is the container's resolver list.
func (s *Session) dnsServers() []string {
	if s.dns == nil || s.dnsIP == "" {
		return nil
	}
	return []string{s.dnsIP}
}

// Shell runs a shell command in the session container (the `bash` tool).
func (s *Session) Shell(ctx context.Context, command string) (string, error) {
	return s.Exec(ctx, ExecRequest{Cmd: []string{"sh", "-c", command}, WorkDir: s.workspace})
}

// Code runs a snippet in the session container (the `code_exec` tool). python3
// is the default; see langCommand for the supported set.
func (s *Session) Code(ctx context.Context, lang, code string) (string, error) {
	cmd, err := langCommand(lang, code)
	if err != nil {
		return "", err
	}
	return s.Exec(ctx, ExecRequest{Cmd: cmd, WorkDir: s.workspace})
}

// Exec runs one command and renders its result for the model. A non-zero exit
// is reported in the result text rather than as an error, so the model sees
// the output; transport failures are errors.
func (s *Session) Exec(ctx context.Context, req ExecRequest) (string, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", errors.New("containerlayer: session is closed")
	}
	if s.containerID == "" {
		s.mu.Unlock()
		return "", errors.New("containerlayer: session container is not running")
	}
	containerID := s.containerID
	s.mu.Unlock()

	res, err := s.rt.Exec(ctx, containerID, req)
	if err != nil {
		return "", err
	}
	return formatExecResult(res), nil
}

// formatExecResult renders an exec's output. A non-zero exit appends a status
// line so a failing command is visible in the transcript, not silently
// mistaken for success.
func formatExecResult(res ExecResult) string {
	out := res.Stdout
	if res.Stderr != "" {
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += res.Stderr
	}
	out = strings.TrimRight(out, "\n")
	if res.ExitCode != 0 {
		if out != "" {
			out += "\n"
		}
		out += fmt.Sprintf("[exit code %d]", res.ExitCode)
	}
	if out == "" {
		return "(no output)"
	}
	return out
}

// Close tears the session down in the order that leaves no residue: the
// container first (it holds the network), then the host-edge rules, then the
// proxy, then the capture it was writing, then the network. Stopping the proxy
// before flushing the capture is what makes the flush the last word (§7). It is
// idempotent.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	containerID, networkID, firewall, proxy, dns, spec := s.containerID, s.networkID, s.firewall, s.proxy, s.dns, s.spec
	capture := s.capture
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var errs []error
	if containerID != "" {
		if err := s.rt.RemoveContainer(ctx, containerID); err != nil {
			errs = append(errs, err)
		}
	}
	if firewall != nil {
		if err := firewall.Remove(ctx, spec); err != nil {
			errs = append(errs, err)
		}
	}
	if proxy != nil {
		if err := proxy.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if capture != nil {
		if err := capture.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if dns != nil {
		if err := dns.Stop(); err != nil {
			errs = append(errs, err)
		}
	}
	if networkID != "" {
		if err := s.rt.RemoveNetwork(ctx, networkID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// prefixChecker returns a predicate over a normalized prefix set: an address
// is allowed when a pinned prefix contains it.
func prefixChecker(prefixes []netip.Prefix) func(netip.Addr) bool {
	norm := EgressSpec{Allowed: prefixes}.normalized().Allowed
	return func(addr netip.Addr) bool {
		addr = addr.Unmap()
		for _, p := range norm {
			if p.Addr().Is4() != addr.Is4() {
				continue
			}
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
}

// proxyListenAddr picks the fallback proxy's listen address: the operator's
// override, else the session gateway on an ephemeral port.
func proxyListenAddr(override, gateway string) string {
	if strings.TrimSpace(override) != "" {
		return override
	}
	return netip.MustParseAddr(gateway).String() + ":0"
}

// dnsListenAddr picks the harness resolver's listen address: the operator's
// override, else the session gateway on port 53.
func dnsListenAddr(override, gateway string) string {
	if strings.TrimSpace(override) != "" {
		return override
	}
	return netip.MustParseAddr(gateway).String() + ":53"
}

// langCommand maps a `code_exec` language onto the in-container command that
// runs the snippet. python3 is first and the default (§5.1).
func langCommand(lang, code string) ([]string, error) {
	if strings.TrimSpace(code) == "" {
		return nil, errors.New("code is required")
	}
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "", "python", "python3":
		return []string{"python3", "-c", code}, nil
	case "sh", "bash", "shell":
		return []string{"sh", "-c", code}, nil
	case "node", "nodejs", "javascript", "js":
		return []string{"node", "-e", code}, nil
	case "ruby":
		return []string{"ruby", "-e", code}, nil
	case "perl":
		return []string{"perl", "-e", code}, nil
	case "go", "golang":
		// Go needs a file; base64 keeps the snippet free of shell quoting
		// hazards.
		encoded := base64.StdEncoding.EncodeToString([]byte(code))
		script := fmt.Sprintf(`d=$(mktemp -d) && printf %%s %s | base64 -d > "$d/main.go" && cd "$d" && go run .`, encoded)
		return []string{"sh", "-c", script}, nil
	default:
		return nil, fmt.Errorf("code_exec: unsupported lang %q (supported: python3, sh, node, ruby, perl, go)", lang)
	}
}
