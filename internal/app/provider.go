package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/mobley-trent/styx-agent/internal/config"
	"github.com/mobley-trent/styx-agent/internal/model"
)

// errNoAPIKey marks a turn the deferred provider refused because the credential
// is absent. The status bar names this state from the sentinel rather than by
// parsing message text.
var errNoAPIKey = errors.New("provider credential is not set")

// lazyModelClient defers provider resolution to the first model turn (§1 "fail
// on demand"). Startup never refuses for a missing API key or an unreachable
// provider; those failures surface at their point of use as a recoverable turn
// error, and the harness reports the degraded state in the status bar.
//
// A successful resolution is cached; a failed one is not, so a later turn
// retries and a transient outage or a corrected provider recovers without a
// restart. It is wiring, not policy: it decides nothing about what may run, it
// only moves the provider's construction to where the provider is needed.
type lazyModelClient struct {
	// resolve builds the concrete client, or returns the reason it cannot. It
	// runs under the client's lock, at most once per successful build, again
	// after each failure.
	resolve func(context.Context) (model.ModelClient, error)

	mu     sync.Mutex
	client model.ModelClient
	// status is the status bar's degraded-provider marker: empty when the
	// provider is healthy or untried, or the reason a build last failed.
	status string
}

var _ model.ModelClient = (*lazyModelClient)(nil)

// newLazyModelClient wraps a deferred provider build. initialStatus is the
// degraded marker already known before any turn — a missing credential, for
// instance — and is empty when no problem is known.
func newLazyModelClient(resolve func(context.Context) (model.ModelClient, error), initialStatus string) *lazyModelClient {
	return &lazyModelClient{resolve: resolve, status: initialStatus}
}

// StreamTurn builds the provider on first use, then delegates. A failed build
// is returned as the turn error and is not cached: the next turn retries.
func (c *lazyModelClient) StreamTurn(ctx context.Context, req model.ModelRequest) (<-chan model.StreamEvent, error) {
	client, err := c.ensure(ctx)
	if err != nil {
		return nil, err
	}
	return client.StreamTurn(ctx, req)
}

// ensure returns the resolved provider, building it on first use.
func (c *lazyModelClient) ensure(ctx context.Context) (model.ModelClient, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client != nil {
		return c.client, nil
	}
	client, err := c.resolve(ctx)
	if err != nil {
		c.status = providerStatus(err)
		return nil, err
	}
	c.client = client
	c.status = ""
	return client, nil
}

// ProviderStatus is the status bar's degraded-provider readout: empty when the
// provider is healthy or has not been tried, or a short marker once a build has
// failed.
func (c *lazyModelClient) ProviderStatus() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

// providerStatus maps a deferred-build error onto the status bar's marker.
func providerStatus(err error) string {
	if errors.Is(err, errNoAPIKey) {
		return "no api key"
	}
	return "provider unavailable"
}

// providerPool keeps one lazily resolved client per declared provider
// (docs/providers-and-routing.md §5). A turn routes by the model's declared
// provider, so provider B being down never fails a turn routed to A.
type providerPool struct {
	cfg       *config.Config
	clients   map[string]*lazyModelClient
	providers map[string]config.Provider
	order     []string
}

var _ model.ModelClient = (*providerPool)(nil)

// newProviderPool builds the per-provider deferred clients. It contacts no
// network and constructs no concrete client until a turn names one of a
// provider's models.
func newProviderPool(cfg *config.Config, opts Options, env func(string) string) *providerPool {
	pool := &providerPool{
		cfg:       cfg,
		clients:   make(map[string]*lazyModelClient, len(cfg.Providers)),
		providers: make(map[string]config.Provider, len(cfg.Providers)),
	}
	for _, p := range cfg.Providers {
		p := p
		pool.providers[p.Name] = p
		pool.order = append(pool.order, p.Name)
		initial := ""
		if p.APIKeyEnv != "" && strings.TrimSpace(env(p.APIKeyEnv)) == "" {
			initial = "no api key"
		}
		pool.clients[p.Name] = newLazyModelClient(func(ctx context.Context) (model.ModelClient, error) {
			return pool.build(ctx, p, opts, env)
		}, initial)
	}
	return pool
}

// build resolves one provider's credential and endpoint, validates its
// declared models against GET /models, and returns the concrete client.
func (p *providerPool) build(ctx context.Context, prov config.Provider, opts Options, env func(string) string) (model.ModelClient, error) {
	key := ""
	if prov.APIKeyEnv != "" {
		key = strings.TrimSpace(env(prov.APIKeyEnv))
		if key == "" {
			return nil, fmt.Errorf("%w: provider %s: %s is not set; set it and retry the prompt (§10.5: secrets are env-only)",
				errNoAPIKey, prov.Name, prov.APIKeyEnv)
		}
	}
	base := prov.BaseURL
	if prov.Name == config.DefaultProviderName {
		if override := strings.TrimSpace(env("STYX_BASE_URL")); override != "" {
			if err := config.ValidateProviderBaseURL(override); err != nil {
				return nil, fmt.Errorf("styx: STYX_BASE_URL: %w", err)
			}
			base = strings.TrimRight(override, "/")
		}
	}
	infos := make([]model.Info, 0)
	for _, info := range p.cfg.ModelInfo() {
		if info.Provider == prov.Name {
			infos = append(infos, info)
		}
	}
	defaultModel := ""
	for _, info := range infos {
		if info.ID == p.cfg.Model {
			defaultModel = info.ID
			break
		}
	}
	client, err := model.NewDeepSeek(model.DeepSeekConfig{
		APIKey:       key,
		BaseURL:      base,
		Models:       infos,
		DefaultModel: defaultModel,
		Provider: &model.ProviderSpec{
			Name:        prov.Name,
			BaseURL:     base,
			StrictTools: prov.Capabilities.StrictTools,
			Reasoning:   prov.Capabilities.Reasoning,
			Billing:     prov.Billing,
			StrictPath:  prov.StrictPath,
		},
	})
	if err != nil {
		return nil, err
	}
	if !opts.SkipModelCheck {
		if err := client.Validate(ctx); err != nil {
			return nil, fmt.Errorf("styx: provider %s: model validation failed: %w", prov.Name, err)
		}
	}
	return client, nil
}

// StreamTurn routes the request to the client of the provider owning the
// requested model. The model never falls back to another provider.
func (p *providerPool) StreamTurn(ctx context.Context, req model.ModelRequest) (<-chan model.StreamEvent, error) {
	id := req.Model
	if id == "" {
		id = p.cfg.Model
	}
	m, ok := p.cfg.ModelByID(id)
	if !ok {
		return nil, fmt.Errorf("%w: %q is not in the pinned set", model.ErrUnknownModel, id)
	}
	client, ok := p.clients[m.EffectiveProvider()]
	if !ok {
		return nil, fmt.Errorf("%w: model %q names unknown provider %q", model.ErrUnknownModel, id, m.EffectiveProvider())
	}
	return client.StreamTurn(ctx, req)
}

// ProviderStatus is the status bar's degraded-provider readout: one marker per
// degraded provider, the root's first and comma-joined when several are down.
// For the single default DeepSeek provider the historical short marker is
// preserved.
func (p *providerPool) ProviderStatus() string {
	root := p.cfg.Model
	var rootProvider string
	if m, ok := p.cfg.ModelByID(root); ok {
		rootProvider = m.EffectiveProvider()
	}
	names := p.orderedProviders(rootProvider)
	var parts []string
	for _, name := range names {
		status := ""
		if c := p.clients[name]; c != nil {
			status = c.ProviderStatus()
		}
		if status == "" {
			continue
		}
		if len(p.order) == 1 && name == config.DefaultProviderName {
			parts = append(parts, status)
		} else {
			parts = append(parts, name+" "+status)
		}
	}
	return strings.Join(parts, ", ")
}

// orderedProviders lists provider names with rootProvider first, preserving
// declaration order for the rest.
func (p *providerPool) orderedProviders(rootProvider string) []string {
	out := make([]string, 0, len(p.order))
	if rootProvider != "" {
		out = append(out, rootProvider)
	}
	for _, name := range p.order {
		if name != rootProvider {
			out = append(out, name)
		}
	}
	return out
}

// degradedStrictProviders returns the providers whose declared capabilities
// lack strict_tools, in declaration order (§6).
func (p *providerPool) degradedStrictProviders() []config.Provider {
	var out []config.Provider
	for _, name := range p.order {
		if prov := p.providers[name]; !prov.Capabilities.StrictTools {
			out = append(out, prov)
		}
	}
	return out
}
