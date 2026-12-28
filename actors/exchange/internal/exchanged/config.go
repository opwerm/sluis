// Package exchanged is exchange: it serves the token exchange grant of RFC 8693 that entry routes to it (ADR 0022,
// "Proofs and the exchange"; ADR 0017, "Step-up"). It checks the subject token, asks policy whether the person's token
// may become a token for the audience, and has signer sign an access token for that audience.
//
// exchange holds no storage, key or audit credential at rest. It reads config and the clients through store@, keeps
// the published keys of trusted issuers and the marks of presented proofs in two temp kinds, and holds only caches in
// memory.
package exchanged

import (
	"context"
	"errors"
	"time"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	lifetimekit "sluis.id/kits/go/lifetime"
	"sluis.id/kits/go/store"
)

const (
	// developmentEnvironment is the Boundary.environment that lets a URL be http on loopback (decision D-11). Any
	// other value, and an empty one, is a strict boundary.
	developmentEnvironment = "development"

	// singleton is the id of a singleton config kind (decision D-17).
	singleton = "default"

	// hardCap is the longest lifetime of any token (ADR 0020, "Lifetimes": the built-in maximum of one hour).
	hardCap = lifetimekit.Maximum
)

// Config reads the configuration and the kinds of exchange from store@.
type Config struct {
	boundary *store.Client[*configv2alpha1.Boundary]
	trust    *store.Client[*configv2alpha1.ExchangeTrust]
	life     *store.Client[*configv2alpha1.TokenLifetime]
	clients  *store.Client[*configv2alpha1.InstallationClient]
	secrets  *store.Client[*configv2alpha1.InstallationClientSecret]
	keys     *store.Client[*exchangev2alpha1.VerifierKeyCache]
	replay   *store.Client[*exchangev2alpha1.ReplayGuard]
	// store is the client the others are made over, for the marks of client assertions (kits/go/clientauth).
	store storev2alpha1connect.StoreServiceClient
}

// NewConfig returns the reader over the client of store@.
func NewConfig(c storev2alpha1connect.StoreServiceClient) (*Config, error) {
	out := Config{store: c}
	var err error
	if out.boundary, err = store.New(c, "Boundary", func() *configv2alpha1.Boundary { return &configv2alpha1.Boundary{} }); err != nil {
		return nil, err
	}
	if out.trust, err = store.New(c, "ExchangeTrust", func() *configv2alpha1.ExchangeTrust { return &configv2alpha1.ExchangeTrust{} }); err != nil {
		return nil, err
	}
	if out.life, err = store.New(c, "TokenLifetime", func() *configv2alpha1.TokenLifetime { return &configv2alpha1.TokenLifetime{} }); err != nil {
		return nil, err
	}
	if out.clients, err = store.New(c, "InstallationClient", func() *configv2alpha1.InstallationClient { return &configv2alpha1.InstallationClient{} }); err != nil {
		return nil, err
	}
	if out.secrets, err = store.New(c, "InstallationClientSecret", func() *configv2alpha1.InstallationClientSecret { return &configv2alpha1.InstallationClientSecret{} }); err != nil {
		return nil, err
	}
	if out.keys, err = store.New(c, "VerifierKeyCache", func() *exchangev2alpha1.VerifierKeyCache { return &exchangev2alpha1.VerifierKeyCache{} }); err != nil {
		return nil, err
	}
	if out.replay, err = store.New(c, "ReplayGuard", func() *exchangev2alpha1.ReplayGuard { return &exchangev2alpha1.ReplayGuard{} }); err != nil {
		return nil, err
	}
	return &out, nil
}

// Boundary reads the boundary's document.
func (c *Config) Boundary(ctx context.Context) (*configv2alpha1.Boundary, error) {
	it, err := c.boundary.Get(ctx, "", singleton)
	if err != nil {
		return nil, err
	}
	return it.Value, nil
}

// Trust reads ExchangeTrust. A boundary that declares none trusts no other issuer.
func (c *Config) Trust(ctx context.Context) (*configv2alpha1.ExchangeTrust, error) {
	it, err := c.trust.Get(ctx, "", singleton)
	if errors.Is(err, store.ErrNotFound) {
		return &configv2alpha1.ExchangeTrust{}, nil
	}
	if err != nil {
		return nil, err
	}
	return it.Value, nil
}

// AccessLifetime is the default lifetime of an access token of the issuer: TokenLifetime.access_token, or the
// built-in maximum when the boundary declares none (ADR 0020, "Lifetimes").
func (c *Config) AccessLifetime(ctx context.Context) (time.Duration, error) {
	it, err := c.life.Get(ctx, "", singleton)
	if errors.Is(err, store.ErrNotFound) {
		return hardCap, nil
	}
	if err != nil {
		return 0, err
	}
	if d := it.Value.GetAccessToken().AsDuration(); d > 0 {
		return d, nil
	}
	return hardCap, nil
}

// AgentLifetimes are the two lifetimes of agent sessions that an exchange holds to (ADR 0018, "Agent sessions"): that
// of an agent's access token, and how long a session may go without a refresh. Each is capped at its built-in maximum,
// and the idle limit never exceeds the absolute limit, as session does it.
func (c *Config) AgentLifetimes(ctx context.Context) (access, idle time.Duration, err error) {
	v := &configv2alpha1.TokenLifetime{}
	it, err := c.life.Get(ctx, "", singleton)
	switch {
	case err == nil:
		v = it.Value
	case !errors.Is(err, store.ErrNotFound):
		return 0, 0, err
	}
	capped := func(d, maximum, def time.Duration) time.Duration {
		if d <= 0 {
			return def
		}
		return min(d, maximum)
	}
	absolute := capped(v.GetAgentSessionAbsolute().AsDuration(), lifetimekit.AgentSessionMaximum, lifetimekit.AgentSession)
	access = min(capped(v.GetAgentAccessToken().AsDuration(), lifetimekit.AgentAccessMaximum, lifetimekit.AgentAccess), absolute)
	idle = min(capped(v.GetAgentRefreshIdle().AsDuration(), lifetimekit.AgentIdleMaximum, lifetimekit.AgentIdle), absolute)
	return access, idle, nil
}

// Client reads the InstallationClient of an id. store.ErrNotFound says there is none; an id that is not an address
// part is the same answer.
func (c *Config) Client(ctx context.Context, id string) (*configv2alpha1.InstallationClient, error) {
	if store.ValidateID(id) != nil {
		return nil, store.ErrNotFound
	}
	it, err := c.clients.Get(ctx, "", id)
	if err != nil {
		return nil, err
	}
	return it.Value, nil
}

// Secret is the secret of an installation client, from the secret source through store@ (ADR 0005, "Secret sources").
// found is false when there is none, whatever the reason: no such client, a client with no secret named, or a secret
// the source does not hold. An error is an outage. It implements clientauth.SecretSource.
func (c *Config) Secret(ctx context.Context, id string) (secret []byte, found bool, err error) {
	if store.ValidateID(id) != nil {
		return nil, false, nil
	}
	it, err := c.secrets.Get(ctx, "", id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return it.Value.GetSecret(), true, nil
}

// Tenant is the tenant of a client.
type Tenant struct {
	ID string
}

// TenantOf is the tenant of an audience client. Until Tenant items exist, every client of the boundary belongs to
// Boundary.default_tenant (decision D-4). The tenant comes from the client, never from the request.
func TenantOf(b *configv2alpha1.Boundary) (Tenant, error) {
	id := b.GetDefaultTenant()
	if id == "" || store.ValidateID(id) != nil {
		return Tenant{}, errors.New("no default tenant")
	}
	return Tenant{ID: id}, nil
}

// development says whether the boundary is a development one.
func development(b *configv2alpha1.Boundary) bool {
	return b.GetEnvironment() == developmentEnvironment
}
