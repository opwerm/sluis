package sessiond

import (
	"context"
	"errors"
	"time"

	configv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/config/v2alpha1"
	"github.com/opwerm/sluis/v2/kits/go/store"
)

// errPasskeysOff says the installation has no passkey configuration: no FrontHost named default, or no SignInMethods.
// Passkeys are then off: nothing registers and nothing signs in with one.
var errPasskeysOff = errors.New("sessiond: passkeys are off")

// PasskeyConfig is the passkey configuration of the boundary: the relying party and what a passkey sign-in states.
type PasskeyConfig struct {
	host    *configv2alpha1.FrontHost
	methods *configv2alpha1.SignInMethods
}

// Passkeys reads the passkey configuration. It lists the kinds and does not Get one, because a boundary with passkeys off
// is asked by every request that names the passkey acr, and a Get of a document that is not there is a refusal that store@
// audits each time (ADR 0005). errPasskeysOff says the boundary has no FrontHost named default or no SignInMethods.
func (c *Config) Passkeys(ctx context.Context) (*PasskeyConfig, error) {
	out := &PasskeyConfig{}
	hosts, _, err := c.fronts.List(ctx, "", store.PageSize(200))
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		if h.ID == singletonID {
			out.host = h.Value
		}
	}
	ms, _, err := c.methods.List(ctx, "", store.PageSize(2))
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if m.ID == singletonID {
			out.methods = m.Value
		}
	}
	if out.host == nil || out.methods == nil {
		return nil, errPasskeysOff
	}
	return out, nil
}

// RegistrationClient is the client whose admission a passkey registration is decided on: the one SignInMethods names (owner
// decision 10 of 2026-11-08). The set is refused at load when it names none that signs people in, so an empty answer or an
// unknown client here is a configuration that changed under a running instance, and the registration is refused.
func (p *PasskeyConfig) RegistrationClient() string { return p.methods.GetRegistrationClient() }

// ACR is the acr that a passkey sign-in states in its tokens, and that a request asks for in acr_values.
func (p *PasskeyConfig) ACR() string { return p.methods.GetPasskeyAcr() }

// defaultUpstreamRecheck is the longest a person may sign in with a passkey without a sign-in at the upstream, when
// SignInMethods does not say: someone who has left the directory is out within this time.
const defaultUpstreamRecheck = 14 * 24 * time.Hour

// UpstreamRecheck is the longest a passkey sign-in may go without a sign-in at the upstream. The loader holds the value between
// 1 hour and 90 days; one that is not positive got past it, and is read as the default and not as "never".
func (p *PasskeyConfig) UpstreamRecheck() time.Duration {
	if d := p.methods.GetUpstreamRecheck(); d != nil && d.AsDuration() > 0 {
		return d.AsDuration()
	}
	return defaultUpstreamRecheck
}
