// Package config implements configuration: global and project YAML merge
// (project wins), environment-only secrets, and defaults.
//
// Boundary rule: config is loaded once at startup and passed down; it may
// narrow permission defaults but can never weaken ROE hard limits or
// engagement scope checks.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mobley-trent/styx-agent/internal/agent/subagent"
	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/policy"
)

// Compaction mode values (§4.5).
const (
	// ModeAuto fires compaction between turns when the threshold is crossed.
	ModeAuto = "auto"
	// ModeManual leaves compaction to the operator's /compact.
	ModeManual = "manual"
)

// Spec defaults (§10.3, §4.5).
const (
	// DefaultCompactionThreshold is the context-window fraction that fires
	// compaction.
	DefaultCompactionThreshold = 0.85
	// DefaultCompactionKeepTurns is how many recent turns stay verbatim.
	DefaultCompactionKeepTurns = 10
)

// Provider is one declared model endpoint (docs/providers-and-routing.md §2).
// It names the endpoint, the environment variable its credential is read from,
// its declared capabilities, and its billing clock.
type Provider struct {
	// Name is unique within the config and names the provider in errors,
	// /status, and the status bar.
	Name string
	// BaseURL is the OpenAI-compatible base; trailing slash trimmed, a path
	// preserved as written.
	BaseURL string
	// APIKeyEnv names the environment variable holding the credential. Empty
	// means no credential is sent.
	APIKeyEnv string
	// Capabilities is the closed capability set.
	Capabilities Capabilities
	// Billing is BillingPeakHalved or BillingFlat.
	Billing string
	// StrictPath is appended to BaseURL for strict-tool requests.
	StrictPath string
}

// Capabilities is a provider's declared capability set (§2.3). Absent keys
// mean the less capable behaviour.
type Capabilities struct {
	// StrictTools enables schema-enforced tool arguments on the wire.
	StrictTools bool
	// Reasoning enables the separate reasoning_content channel.
	Reasoning bool
}

// Billing clock values (§3.3).
const (
	// BillingPeakHalved applies DeepSeek's weekday peak windows and halves
	// off-peak.
	BillingPeakHalved = model.BillingPeakHalved
	// BillingFlat charges the stated rates at any hour (the default).
	BillingFlat = model.BillingFlat
)

// DefaultProviderName is the provider a model with no provider key names.
const DefaultProviderName = "deepseek"

// Model is one pinned model in the operator's configuration (§3.1). Model IDs
// are pinned, never aliases, and carry the context-window size the compaction
// trigger rescales from.
type Model struct {
	// ID is styx's identity key for the model ("deepseek-flash").
	ID string `yaml:"id"`
	// Provider names the provider this model belongs to; empty means
	// DefaultProviderName.
	Provider string `yaml:"provider"`
	// WireModel is the string sent to the provider; empty defaults to ID.
	WireModel string `yaml:"wire_model"`
	// ContextWindow is the model's context size in tokens.
	ContextWindow int `yaml:"context_window"`
	// InputPerMillion is the peak cache-miss prompt rate, USD per 1M tokens.
	InputPerMillion float64 `yaml:"input_per_million"`
	// OutputPerMillion is the peak completion rate, USD per 1M tokens.
	OutputPerMillion float64 `yaml:"output_per_million"`
	// CacheHitPerMillion is the peak cached-prompt input rate, USD per 1M.
	CacheHitPerMillion float64 `yaml:"cache_hit_per_million"`
}

// Priced reports whether the model sets at least one of its three rates, i.e.
// whether a turn it produced has a price the budget cap can count
// (docs/budget-cap.md §2.1). A model with none is unpriced: a budgeted run
// refuses to start against it rather than invent a default rate.
func (m Model) Priced() bool {
	return m.InputPerMillion != 0 || m.OutputPerMillion != 0 || m.CacheHitPerMillion != 0
}

// EffectiveProvider is the provider name the model resolves to.
func (m Model) EffectiveProvider() string {
	if strings.TrimSpace(m.Provider) == "" {
		return DefaultProviderName
	}
	return m.Provider
}

// EffectiveWireModel is the string sent to the provider (§3.1).
func (m Model) EffectiveWireModel() string {
	if strings.TrimSpace(m.WireModel) == "" {
		return m.ID
	}
	return m.WireModel
}

// Info maps a configured model onto the model layer's descriptor with the
// built-in DeepSeek provider's facts as the legacy default. Config.ModelInfo
// uses the configured provider's facts instead.
func (m Model) Info() model.Info {
	p := deepseekProvider()
	return m.info(p)
}

// info maps a model onto the model layer's descriptor with its provider's
// billing clock and wire identity.
func (m Model) info(p Provider) model.Info {
	return model.Info{
		ID:            m.ID,
		Provider:      p.Name,
		WireModel:     m.EffectiveWireModel(),
		BaseURL:       p.BaseURL,
		APIKeyEnv:     p.APIKeyEnv,
		StrictTools:   p.Capabilities.StrictTools,
		Reasoning:     p.Capabilities.Reasoning,
		StrictPath:    p.StrictPath,
		Billing:       p.Billing,
		ContextWindow: m.ContextWindow,
		Pricing: model.Pricing{
			InputPerMillion:    m.InputPerMillion,
			OutputPerMillion:   m.OutputPerMillion,
			CacheHitPerMillion: m.CacheHitPerMillion,
			Billing:            p.Billing,
		},
	}
}

// deepseekProvider is the built-in default provider entry.
func deepseekProvider() Provider {
	return Provider{
		Name:         DefaultProviderName,
		BaseURL:      model.DefaultDeepSeekBaseURL,
		APIKeyEnv:    "DEEPSEEK_API_KEY",
		Capabilities: Capabilities{StrictTools: true, Reasoning: true},
		Billing:      BillingPeakHalved,
		StrictPath:   model.DefaultBetaPath,
	}
}

// Compaction is the §4.5 context-management configuration.
type Compaction struct {
	// Mode is auto or manual.
	Mode string `yaml:"mode"`
	// Threshold is the context-window fraction that fires compaction.
	Threshold float64 `yaml:"threshold"`
	// KeepTurns is how many recent conversation turns stay verbatim.
	KeepTurns int `yaml:"keep_turns"`
}

// Config is the merged, validated configuration: built-in defaults, then the
// global file, then the project file (§10.3: project wins on conflict).
type Config struct {
	// Providers is the declared provider set (docs/providers-and-routing.md §2).
	Providers []Provider
	// Models is the pinned model set.
	Models []Model
	// Model is the default model ID; it must name one of Models.
	Model string
	// Routing maps a role ("summarizer" or a preset name) to a model ID (§4).
	// An absent role follows the root model.
	Routing map[string]string
	// Compaction is the context-management settings.
	Compaction Compaction
	// UpdateNotifier enables the single releases-latest fetch (§12.3).
	UpdateNotifier bool
	// Rules is the project config's permission-rule overlay (§6.1). It may
	// narrow defaults and widen prompts to allows, but never weakens ROE hard
	// limits or engagement scope checks — the policy engine enforces that.
	Rules []policy.Rule
	// Container configures the per-session container (§5.2).
	Container Container
	// MCP configures the project's external MCP servers (§5.5).
	MCP MCP
}

// Container is the session-container configuration. The harness ships a
// verified default image — pinned by digest and signed by the sandbox workflow
// (docs/sandbox-image.md) — and the operator may pin another, plus any egress
// destinations beyond the engagement scope (model endpoints, package mirrors)
// that the container may reach.
type Container struct {
	// Image is the session image, pinned by digest. Empty means the pinned
	// default. A digest that is not the official one runs only under
	// --allow-unverified-image: the waiver is a flag, never this key.
	Image string
	// EgressAllow is extra allowed destinations beyond the engagement scope,
	// as IP literals or CIDRs.
	EgressAllow []string
}

// MCP is the per-project external-capability configuration (§5.5). styx ships
// no MCP servers; the operator pins their own, and the harness launches each
// over stdio and exposes its tools as ordinary descriptors behind the same
// policy gate.
type MCP struct {
	// Servers is the configured server set, in declaration order. An empty
	// set means no external capabilities — the built-in tools only.
	Servers []MCPServer
}

// MCPServer is one configured MCP server (§5.5,
// docs/mcp-remote-and-oauth.md §2). The harness is the client: over stdio the
// command is the server, over HTTP the url is. The transport is explicit here,
// resolved from the declared keys when the operator left it out.
type MCPServer struct {
	// Name identifies the server. It namespaces the server's tools
	// (mcp__<name>__<tool>) and keys the policy rule table.
	Name string
	// Transport is TransportStdio or TransportHTTP.
	Transport string
	// Command is the executable to launch (stdio only).
	Command string
	// Args are the command's arguments (stdio only).
	Args []string
	// Env is extra environment entries (KEY=VALUE) for the launched process
	// (stdio only). Secrets belong here only as references the operator
	// accepts entering a project config; styx itself never reads credentials
	// from config.
	Env []string
	// URL is the remote endpoint (http only). It must be https, or http on a
	// loopback host.
	URL string
	// Auth is the remote credential mode: AuthOAuth, AuthBearer, or AuthNone
	// (http only).
	Auth string
	// TokenEnv names the environment variable holding a bearer token. It is
	// the variable's name, never a value, and it is read at connect time.
	TokenEnv string
	// ClientID is a preregistered OAuth client id (http + AuthOAuth only).
	ClientID string
	// Timeout is one request's budget, discovery calls included (http only).
	Timeout time.Duration
	// ConnectTimeout bounds TCP, TLS, and initialize (http only).
	ConnectTimeout time.Duration
	// MaxResponseBytes caps one response body or SSE event (http only).
	MaxResponseBytes int
	// MaxRetries is the transport's retry count for a failed request (http
	// only).
	MaxRetries int
	// Disabled leaves the server configured but unlaunched. It is how an
	// operator parks a server without deleting its block.
	Disabled bool
}

// IsHTTP reports whether the server is reached over streamable HTTP.
func (s MCPServer) IsHTTP() bool { return s.Transport == TransportHTTP }

// Enabled returns the servers that should be connected, in declaration order.
func (m MCP) Enabled() []MCPServer {
	out := make([]MCPServer, 0, len(m.Servers))
	for _, s := range m.Servers {
		if !s.Disabled {
			out = append(out, s)
		}
	}
	return out
}

// MCP transport and auth values (docs/mcp-remote-and-oauth.md §2). A server's
// transport is inferred from the keys it declares when it is not set
// explicitly, and no other transport or auth value is accepted.
const (
	// TransportStdio launches the entry's command as a subprocess.
	TransportStdio = "stdio"
	// TransportHTTP reaches the entry's url over streamable HTTP.
	TransportHTTP = "http"

	// AuthOAuth is the default remote auth: an operator-driven OAuth flow.
	AuthOAuth = "oauth"
	// AuthBearer sends a static token read from TokenEnv.
	AuthBearer = "bearer"
	// AuthNone reaches an open server with no credential.
	AuthNone = "none"
)

// MCP limits (docs/mcp-remote-and-oauth.md §2, §3). Each has a default because
// an unbounded remote server could hang the harness or flood the context window.
const (
	// DefaultMCPServerTimeout is one request's budget, discovery included.
	DefaultMCPServerTimeout = 30 * time.Second
	// DefaultMCPConnectTimeout bounds dialing, TLS, and initialize.
	DefaultMCPConnectTimeout = 10 * time.Second
	// DefaultMCPMaxResponseBytes caps one response body or SSE event (1 MiB).
	DefaultMCPMaxResponseBytes = 1 << 20
	// DefaultMCPMaxRetries is the SDK's retry count, below its own default of 5
	// so a dead endpoint fails visibly fast.
	DefaultMCPMaxRetries = 3
)

// Defaults returns the built-in configuration: the pinned DeepSeek models of
// §3.1 with their published peak pricing (docs/research/2026-09-28-deepseek-api.md),
// auto compaction at the spec's threshold, and the update notifier on.
func Defaults() *Config {
	return &Config{
		Providers: []Provider{deepseekProvider()},
		Models: []Model{
			{
				ID:                 model.DefaultModelID,
				Provider:           DefaultProviderName,
				ContextWindow:      1_000_000,
				InputPerMillion:    0.30,
				OutputPerMillion:   1.20,
				CacheHitPerMillion: 0.006,
			},
			{
				ID:                 "deepseek-v4-pro",
				Provider:           DefaultProviderName,
				ContextWindow:      1_000_000,
				InputPerMillion:    1.32,
				OutputPerMillion:   3.96,
				CacheHitPerMillion: 0.044,
			},
		},
		Model: model.DefaultModelID,
		Compaction: Compaction{
			Mode:      ModeAuto,
			Threshold: DefaultCompactionThreshold,
			KeepTurns: DefaultCompactionKeepTurns,
		},
		UpdateNotifier: true,
	}
}

// DefaultGlobalPath is the global config location (§10.3): XDG_CONFIG_HOME
// when set, else ~/.config. It returns "" when no home directory is known.
func DefaultGlobalPath() string {
	if dir := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); dir != "" {
		return filepath.Join(dir, "styx", "config.yaml")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "styx", "config.yaml")
}

// ProjectPath is the project config overlay location for a project directory
// (§10.3).
func ProjectPath(projectDir string) string {
	return filepath.Join(projectDir, ".styx", "config.yaml")
}

// Load merges the global and project files over Defaults. An empty path is
// skipped; a path that does not exist is not an error (the file is optional),
// but a file that exists and does not parse or validate is. Project values win
// on conflict (§10.3).
func Load(globalPath, projectPath string) (*Config, error) {
	cfg := Defaults()
	for _, path := range []struct{ role, path string }{
		{"global", globalPath},
		{"project", projectPath},
	} {
		if strings.TrimSpace(path.path) == "" {
			continue
		}
		doc, err := readFile(path.path)
		if err != nil {
			return nil, fmt.Errorf("config: %s config %s: %w", path.role, path.path, err)
		}
		if doc == nil {
			continue
		}
		if err := cfg.apply(doc); err != nil {
			return nil, fmt.Errorf("config: %s config %s: %w", path.role, path.path, err)
		}
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// readFile reads one config document. A missing file returns (nil, nil): the
// layer is simply absent. Unknown keys are tolerated by design (the same-major
// compatibility contract, §10.3).
func readFile(path string) (*fileDoc, error) {
	//nolint:gosec // config paths are operator-supplied by design (§10.3).
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var doc fileDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	return &doc, nil
}

// fileDoc mirrors the on-disk YAML keys. Every field is a pointer or slice so
// "absent" is distinguishable from "set to the zero value": only values the
// operator actually declared override the layer beneath.
type fileDoc struct {
	Model          *string           `yaml:"model"`
	Models         []Model           `yaml:"models"`
	Providers      []providerDoc     `yaml:"providers"`
	Routing        map[string]string `yaml:"routing"`
	Compaction     *compactionDoc    `yaml:"compaction"`
	UpdateNotifier *bool             `yaml:"update_notifier"`
	Permissions    *permissionsDoc   `yaml:"permissions"`
	Container      *containerDoc     `yaml:"container"`
	MCP            *mcpDoc           `yaml:"mcp"`
}

// providerDoc is one declared provider block (docs/providers-and-routing.md
// §2.1). Capabilities is a closed map so an unknown key is refused rather than
// silently ignored.
type providerDoc struct {
	Name         *string         `yaml:"name"`
	BaseURL      *string         `yaml:"base_url"`
	APIKeyEnv    *string         `yaml:"api_key_env"`
	Capabilities map[string]bool `yaml:"capabilities"`
	Billing      *string         `yaml:"billing"`
	StrictPath   *string         `yaml:"strict_path"`
}

// mcpDoc is the MCP server block (§5.5).
type mcpDoc struct {
	Servers []mcpServerDoc `yaml:"servers"`
}

// mcpServerDoc is one configured MCP server. Durations are strings so the
// operator writes "30s"; a value that is not a duration is a config error.
type mcpServerDoc struct {
	Name             *string  `yaml:"name"`
	Transport        *string  `yaml:"transport"`
	Command          *string  `yaml:"command"`
	Args             []string `yaml:"args"`
	Env              []string `yaml:"env"`
	URL              *string  `yaml:"url"`
	Auth             *string  `yaml:"auth"`
	TokenEnv         *string  `yaml:"token_env"`
	ClientID         *string  `yaml:"client_id"`
	Timeout          *string  `yaml:"timeout"`
	ConnectTimeout   *string  `yaml:"connect_timeout"`
	MaxResponseBytes *int     `yaml:"max_response_bytes"`
	MaxRetries       *int     `yaml:"max_retries"`
	Disabled         *bool    `yaml:"disabled"`
}

// containerDoc is the partial container block (§5.2).
type containerDoc struct {
	Image       *string  `yaml:"image"`
	EgressAllow []string `yaml:"egress_allow"`
}

// compactionDoc is the partial compaction block: a file may set any subset.
type compactionDoc struct {
	Mode      *string  `yaml:"mode"`
	Threshold *float64 `yaml:"threshold"`
	KeepTurns *int     `yaml:"keep_turns"`
}

// permissionsDoc is the permission-rule overlay (§6.1).
type permissionsDoc struct {
	Rules []ruleDoc `yaml:"rules"`
}

// ruleDoc is one overlay rule keyed on tool name plus a JSON-pointer parameter
// glob (§6.1).
type ruleDoc struct {
	Tool   string `yaml:"tool"`
	Param  string `yaml:"param"`
	Action string `yaml:"action"`
}

// apply overlays one file's declared values onto the config. A declared value
// that cannot be read (a malformed duration) is an error: half-applying it
// would silently ignore what the operator wrote.
func (c *Config) apply(doc *fileDoc) error {
	if doc.Providers != nil {
		// Providers replace wholesale, like permissions and mcp: the block is
		// a complete declaration, not an append (§2.1).
		providers := make([]Provider, 0, len(doc.Providers))
		for i, d := range doc.Providers {
			p, err := providerFromDoc(d)
			if err != nil {
				return fmt.Errorf("config: providers[%d]: %w", i, err)
			}
			providers = append(providers, p)
		}
		c.Providers = providers
	}
	if doc.Models != nil {
		c.Models = append([]Model(nil), doc.Models...)
	}
	if doc.Model != nil {
		c.Model = *doc.Model
	}
	if doc.Routing != nil {
		c.Routing = make(map[string]string, len(doc.Routing))
		for k, v := range doc.Routing {
			c.Routing[k] = v
		}
	}
	if doc.Compaction != nil {
		if doc.Compaction.Mode != nil {
			c.Compaction.Mode = *doc.Compaction.Mode
		}
		if doc.Compaction.Threshold != nil {
			c.Compaction.Threshold = *doc.Compaction.Threshold
		}
		if doc.Compaction.KeepTurns != nil {
			c.Compaction.KeepTurns = *doc.Compaction.KeepTurns
		}
	}
	if doc.UpdateNotifier != nil {
		c.UpdateNotifier = *doc.UpdateNotifier
	}
	if doc.Permissions != nil {
		// Rules replace wholesale: the project overlay is a complete
		// declaration, not an append (config merge, §10.3).
		c.Rules = make([]policy.Rule, 0, len(doc.Permissions.Rules))
		for _, r := range doc.Permissions.Rules {
			c.Rules = append(c.Rules, policy.Rule{
				Tool:     r.Tool,
				ParamPtr: r.Param,
				Action:   policy.Action(r.Action),
				Source:   "project",
			})
		}
	}
	if doc.Container != nil {
		if doc.Container.Image != nil {
			c.Container.Image = *doc.Container.Image
		}
		if doc.Container.EgressAllow != nil {
			c.Container.EgressAllow = append([]string(nil), doc.Container.EgressAllow...)
		}
	}
	if doc.MCP != nil {
		// Servers replace wholesale, like the permission overlay: the
		// project's MCP block is a complete declaration, not an append.
		c.MCP.Servers = make([]MCPServer, 0, len(doc.MCP.Servers))
		for i, s := range doc.MCP.Servers {
			server, err := mcpServerFromDoc(s)
			if err != nil {
				return fmt.Errorf("config: mcp.servers[%d]: %w", i, err)
			}
			c.MCP.Servers = append(c.MCP.Servers, server)
		}
	}
	return nil
}

// providerFromDoc reads one declared provider block and applies §2.1's
// defaults. Capabilities is a closed enum: an unknown key is a config error.
func providerFromDoc(d providerDoc) (Provider, error) {
	p := Provider{Billing: BillingFlat}
	if d.Name != nil {
		p.Name = strings.TrimSpace(*d.Name)
	}
	if d.BaseURL != nil {
		p.BaseURL = strings.TrimRight(strings.TrimSpace(*d.BaseURL), "/")
	}
	if d.APIKeyEnv != nil {
		p.APIKeyEnv = strings.TrimSpace(*d.APIKeyEnv)
	}
	for key, value := range d.Capabilities {
		switch key {
		case "strict_tools":
			p.Capabilities.StrictTools = value
		case "reasoning":
			p.Capabilities.Reasoning = value
		default:
			return Provider{}, fmt.Errorf("unknown capability %q: want strict_tools or reasoning", key)
		}
	}
	if d.Billing != nil {
		p.Billing = strings.TrimSpace(*d.Billing)
		if p.Billing == "" {
			p.Billing = BillingFlat
		}
	}
	if d.StrictPath != nil {
		p.StrictPath = strings.Trim(strings.TrimSpace(*d.StrictPath), "/")
	}
	return p, nil
}

// mcpServerFromDoc reads one declared server and resolves the values inference
// supplies: the transport from the keys present, the remote auth default, and
// the limits of §2.
func mcpServerFromDoc(s mcpServerDoc) (MCPServer, error) {
	server := MCPServer{
		Args:             append([]string(nil), s.Args...),
		Env:              append([]string(nil), s.Env...),
		Timeout:          DefaultMCPServerTimeout,
		ConnectTimeout:   DefaultMCPConnectTimeout,
		MaxResponseBytes: DefaultMCPMaxResponseBytes,
		MaxRetries:       DefaultMCPMaxRetries,
	}
	if s.Name != nil {
		server.Name = *s.Name
	}
	if s.Transport != nil {
		server.Transport = strings.TrimSpace(*s.Transport)
	}
	if s.Command != nil {
		server.Command = *s.Command
	}
	if s.URL != nil {
		server.URL = strings.TrimSpace(*s.URL)
	}
	if s.Auth != nil {
		server.Auth = strings.TrimSpace(*s.Auth)
	}
	if s.TokenEnv != nil {
		server.TokenEnv = strings.TrimSpace(*s.TokenEnv)
	}
	if s.ClientID != nil {
		server.ClientID = strings.TrimSpace(*s.ClientID)
	}
	if s.Disabled != nil {
		server.Disabled = *s.Disabled
	}
	if s.Timeout != nil {
		d, err := parseMCPDuration("timeout", *s.Timeout)
		if err != nil {
			return MCPServer{}, err
		}
		server.Timeout = d
	}
	if s.ConnectTimeout != nil {
		d, err := parseMCPDuration("connect_timeout", *s.ConnectTimeout)
		if err != nil {
			return MCPServer{}, err
		}
		server.ConnectTimeout = d
	}
	if s.MaxResponseBytes != nil {
		server.MaxResponseBytes = *s.MaxResponseBytes
	}
	if s.MaxRetries != nil {
		server.MaxRetries = *s.MaxRetries
	}
	// The transport is inferred only when the entry does not name one, and
	// only from a key that identifies a side: validate refuses the rest.
	if server.Transport == "" {
		switch {
		case strings.TrimSpace(server.Command) != "":
			server.Transport = TransportStdio
		case server.URL != "":
			server.Transport = TransportHTTP
		}
	}
	if server.Transport == TransportHTTP && server.Auth == "" {
		server.Auth = AuthOAuth
	}
	return server, nil
}

// parseMCPDuration reads one of the entry's duration keys.
func parseMCPDuration(key, raw string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("%s %q: want a duration such as 30s", key, raw)
	}
	return d, nil
}

// validate rejects a merged config the harness cannot run. It runs after the
// merge so a value from either layer is checked once.
func (c *Config) validate() error {
	if err := c.validateProviders(); err != nil {
		return err
	}
	if len(c.Models) == 0 {
		return errors.New("config: models: at least one pinned model is required")
	}
	seen := make(map[string]bool, len(c.Models))
	for i, m := range c.Models {
		if strings.TrimSpace(m.ID) == "" {
			return fmt.Errorf("config: models[%d]: id is required", i)
		}
		if seen[m.ID] {
			return fmt.Errorf("config: models: duplicate model ID %q", m.ID)
		}
		seen[m.ID] = true
		if m.ContextWindow <= 0 {
			return fmt.Errorf("config: models[%d] (%s): context_window must be positive", i, m.ID)
		}
		if _, ok := c.ProviderByName(m.EffectiveProvider()); !ok {
			return fmt.Errorf("config: models[%d] (%s): unknown provider %q", i, m.ID, m.EffectiveProvider())
		}
	}
	if c.Model == "" {
		return errors.New("config: model: a default model ID is required")
	}
	if !seen[c.Model] {
		return fmt.Errorf("config: model %q is not in the pinned model set", c.Model)
	}
	if err := c.validateRouting(seen); err != nil {
		return err
	}
	switch c.Compaction.Mode {
	case ModeAuto, ModeManual:
	default:
		return fmt.Errorf("config: compaction.mode %q: want %q or %q", c.Compaction.Mode, ModeAuto, ModeManual)
	}
	if c.Compaction.Threshold <= 0 || c.Compaction.Threshold > 1 {
		return fmt.Errorf("config: compaction.threshold %v: want a fraction in (0, 1]", c.Compaction.Threshold)
	}
	if c.Compaction.KeepTurns < 0 {
		return fmt.Errorf("config: compaction.keep_turns %d: must not be negative", c.Compaction.KeepTurns)
	}
	for i, r := range c.Rules {
		if strings.TrimSpace(r.Tool) == "" {
			return fmt.Errorf("config: permissions.rules[%d]: tool is required", i)
		}
		switch r.Action {
		case policy.VerdictAllow, policy.VerdictPrompt, policy.VerdictDeny:
		default:
			return fmt.Errorf("config: permissions.rules[%d] (%s): action %q: want allow, prompt, or deny", i, r.Tool, r.Action)
		}
	}
	for i, entry := range c.Container.EgressAllow {
		if err := validateDestination(entry); err != nil {
			return fmt.Errorf("config: container.egress_allow[%d]: %w", i, err)
		}
	}
	return c.validateMCP()
}

// validateProviders checks the declared provider set (§2.1, §2.4).
func (c *Config) validateProviders() error {
	seen := make(map[string]bool, len(c.Providers))
	for i, p := range c.Providers {
		name := strings.TrimSpace(p.Name)
		where := fmt.Sprintf("config: providers[%d]", i)
		if name == "" {
			return fmt.Errorf("%s: name is required", where)
		}
		where = fmt.Sprintf("config: providers[%d] (%s)", i, name)
		if seen[name] {
			return fmt.Errorf("config: providers: duplicate provider name %q", name)
		}
		seen[name] = true
		if strings.TrimSpace(p.BaseURL) == "" {
			return fmt.Errorf("%s: base_url is required", where)
		}
		if err := ValidateProviderBaseURL(p.BaseURL); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		switch p.Billing {
		case BillingPeakHalved, BillingFlat:
		default:
			return fmt.Errorf("%s: billing %q: want %q or %q", where, p.Billing, BillingPeakHalved, BillingFlat)
		}
	}
	return nil
}

// ValidateProviderBaseURL enforces the endpoint scheme rule (§2.4): https is
// required, and http is allowed only for a loopback or private address
// literal. The check is textual; a hostname must use https.
func ValidateProviderBaseURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("base_url %q is not an absolute URL", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		ip, err := netip.ParseAddr(u.Hostname())
		if err == nil && (ip.IsLoopback() || ip.IsPrivate()) {
			return nil
		}
		return fmt.Errorf("base_url %q: http is accepted only for a loopback or private address literal; use https", raw)
	default:
		return fmt.Errorf("base_url %q: want an https URL", raw)
	}
}

// validRouteRoles are the roles routing may name (§4.1, §4.3): summarizer
// plus each built-in preset.
func validRouteRoles() []string {
	roles := []string{"summarizer"}
	for _, name := range subagent.Names() {
		roles = append(roles, name)
	}
	return roles
}

// validateRouting checks the routing map (§4.1, §4.3): keys are summarizer or
// a built-in preset, values are configured model IDs.
func (c *Config) validateRouting(models map[string]bool) error {
	if len(c.Routing) == 0 {
		return nil
	}
	valid := make(map[string]bool)
	roles := validRouteRoles()
	for _, r := range roles {
		valid[r] = true
	}
	keys := make([]string, 0, len(c.Routing))
	for role := range c.Routing {
		keys = append(keys, role)
	}
	sort.Strings(keys)
	for _, role := range keys {
		modelID := c.Routing[role]
		if !valid[role] {
			return fmt.Errorf("config: routing: unknown role %q; valid roles: %s", role, strings.Join(roles, ", "))
		}
		if !models[modelID] {
			return fmt.Errorf("config: routing.%s: model %q is not in the pinned model set", role, modelID)
		}
	}
	return nil
}

// ProviderByName returns the declared provider with the given name.
func (c *Config) ProviderByName(name string) (Provider, bool) {
	for _, p := range c.Providers {
		if p.Name == name {
			return p, true
		}
	}
	return Provider{}, false
}

// ProviderFor returns the provider a model belongs to.
func (c *Config) ProviderFor(m Model) (Provider, bool) {
	return c.ProviderByName(m.EffectiveProvider())
}

// RouteModel resolves a role to a model ID (§4.1): an explicit route, else the
// root model. The root itself has no routing key.
func (c *Config) RouteModel(role string) string {
	if modelID, ok := c.Routing[role]; ok && modelID != "" {
		return modelID
	}
	return c.Model
}

// ReachableModels is the set of model IDs a run can reach: the root model and
// every model routing names (§3.4).
func (c *Config) ReachableModels() []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	add(c.Model)
	for _, role := range validRouteRoles() {
		if id, ok := c.Routing[role]; ok {
			add(id)
		}
	}
	// Include any other routing values (validation has already checked keys).
	for _, id := range c.Routing {
		add(id)
	}
	return out
}

// validateMCP rejects an MCP block the harness cannot launch. A server with no
// name, a duplicate name, or an env entry that is not KEY=VALUE is a config
// error, never silently ignored: a server that quietly failed to launch would
// look like the model simply had no such tool. The remote rules of
// docs/mcp-remote-and-oauth.md §2 follow the same rule — a key that cannot
// take effect is refused rather than half-working.
func (c *Config) validateMCP() error {
	seen := make(map[string]bool, len(c.MCP.Servers))
	for i, s := range c.MCP.Servers {
		name := strings.TrimSpace(s.Name)
		where := fmt.Sprintf("config: mcp.servers[%d]", i)
		if name != "" {
			where = fmt.Sprintf("config: mcp.servers[%d] (%s)", i, name)
		}
		if name == "" {
			return fmt.Errorf("%s: name is required", where)
		}
		if seen[name] {
			return fmt.Errorf("config: mcp.servers: duplicate server name %q", name)
		}
		seen[name] = true

		switch s.Transport {
		case "":
			return fmt.Errorf("%s: one of command or url is required", where)
		case TransportStdio:
			if err := validateStdioServer(where, s); err != nil {
				return err
			}
		case TransportHTTP:
			if err := validateHTTPServer(where, s); err != nil {
				return err
			}
		case "sse":
			return fmt.Errorf("%s: transport %q is not supported: SSE is deprecated in favour of streamable HTTP, use transport: %q", where, s.Transport, TransportHTTP)
		default:
			return fmt.Errorf("%s: transport %q: want %q or %q", where, s.Transport, TransportStdio, TransportHTTP)
		}
	}
	return nil
}

// validateStdioServer rejects an entry whose stdio keys disagree with each
// other, and any key that only describes a remote server.
func validateStdioServer(where string, s MCPServer) error {
	if s.URL != "" {
		return fmt.Errorf("%s: command and url are mutually exclusive", where)
	}
	if strings.TrimSpace(s.Command) == "" {
		return fmt.Errorf("%s: command is required for transport %q", where, TransportStdio)
	}
	if s.Auth != "" {
		return fmt.Errorf("%s: auth applies only to transport %q", where, TransportHTTP)
	}
	if s.TokenEnv != "" {
		return fmt.Errorf("%s: token_env applies only to transport %q", where, TransportHTTP)
	}
	if s.ClientID != "" {
		return fmt.Errorf("%s: client_id applies only to transport %q", where, TransportHTTP)
	}
	for j, entry := range s.Env {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(key) == "" {
			return fmt.Errorf("%s: env[%d] %q: want KEY=VALUE", where, j, entry)
		}
	}
	return nil
}

// validateHTTPServer rejects an entry whose remote keys disagree with each
// other, and any key that carries a stdio shape into a remote server.
func validateHTTPServer(where string, s MCPServer) error {
	if s.Command != "" {
		return fmt.Errorf("%s: command and url are mutually exclusive", where)
	}
	if s.URL == "" {
		return fmt.Errorf("%s: url is required for transport %q", where, TransportHTTP)
	}
	if err := validateMCPURL(s.URL); err != nil {
		return fmt.Errorf("%s: %w", where, err)
	}
	if len(s.Args) > 0 {
		return fmt.Errorf("%s: args applies only to a stdio server", where)
	}
	if len(s.Env) > 0 {
		return fmt.Errorf("%s: env applies only to a stdio server; name a token variable with token_env instead", where)
	}
	switch s.Auth {
	case AuthOAuth, AuthBearer, AuthNone:
	default:
		return fmt.Errorf("%s: auth %q: want %q, %q, or %q", where, s.Auth, AuthOAuth, AuthBearer, AuthNone)
	}
	if s.Auth == AuthBearer {
		if s.TokenEnv == "" {
			return fmt.Errorf("%s: token_env is required with auth: %q", where, AuthBearer)
		}
	} else if s.TokenEnv != "" {
		return fmt.Errorf("%s: token_env is only used with auth: %q", where, AuthBearer)
	}
	if s.ClientID != "" && s.Auth != AuthOAuth {
		return fmt.Errorf("%s: client_id applies only to auth: %q", where, AuthOAuth)
	}
	if s.Timeout <= 0 {
		return fmt.Errorf("%s: timeout %v: want a positive duration", where, s.Timeout)
	}
	if s.ConnectTimeout <= 0 {
		return fmt.Errorf("%s: connect_timeout %v: want a positive duration", where, s.ConnectTimeout)
	}
	if s.MaxResponseBytes <= 0 {
		return fmt.Errorf("%s: max_response_bytes %d: want a positive byte count", where, s.MaxResponseBytes)
	}
	if s.MaxRetries < 0 {
		return fmt.Errorf("%s: max_retries %d: must not be negative", where, s.MaxRetries)
	}
	return nil
}

// validateMCPURL accepts an https endpoint, or http only on a loopback host: a
// bearer token over cleartext is a credential leak the operator did not
// authorize.
func validateMCPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("url %q is not an absolute URL", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("url %q: plain http is accepted only for a loopback host (127.0.0.1, ::1, localhost); use https", raw)
	default:
		return fmt.Errorf("url %q: want an https URL", raw)
	}
}

// isLoopbackHost reports whether a URL's host names the local machine.
func isLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// validateDestination rejects an egress entry the container layer cannot pin.
// An unparseable widening is a config error, never silently ignored.
func validateDestination(entry string) error {
	s := strings.TrimSpace(entry)
	if s == "" {
		return errors.New("empty destination")
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return nil
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return nil
	}
	return fmt.Errorf("destination %q is not an IP or CIDR", entry)
}

// ModelInfo returns the pinned model set in the model layer's shape (§3.2),
// each carrying its provider's declared billing clock and wire identity.
func (c *Config) ModelInfo() []model.Info {
	infos := make([]model.Info, 0, len(c.Models))
	for _, m := range c.Models {
		p, ok := c.ProviderFor(m)
		if !ok {
			p = deepseekProvider()
		}
		infos = append(infos, m.info(p))
	}
	return infos
}

// ModelsForProvider returns the models declared on a provider, in order.
func (c *Config) ModelsForProvider(name string) []Model {
	var out []Model
	for _, m := range c.Models {
		if m.EffectiveProvider() == name {
			out = append(out, m)
		}
	}
	return out
}

// ModelInfoByID returns the model layer's descriptor for a configured model,
// including its provider's billing clock.
func (c *Config) ModelInfoByID(id string) (model.Info, bool) {
	m, ok := c.ModelByID(id)
	if !ok {
		return model.Info{}, false
	}
	p, ok := c.ProviderFor(m)
	if !ok {
		p = deepseekProvider()
	}
	return m.info(p), true
}

// ModelInfoForProvider returns the models declared on a provider in the model
// layer's shape, carrying that provider's facts.
func (c *Config) ModelInfoForProvider(name string) []model.Info {
	p, ok := c.ProviderByName(name)
	if !ok {
		return nil
	}
	var out []model.Info
	for _, m := range c.ModelsForProvider(name) {
		out = append(out, m.info(p))
	}
	return out
}

// ModelByID returns the configured model with the given ID.
func (c *Config) ModelByID(id string) (Model, bool) {
	for _, m := range c.Models {
		if m.ID == id {
			return m, true
		}
	}
	return Model{}, false
}
