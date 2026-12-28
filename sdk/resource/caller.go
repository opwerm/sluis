package resource

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
)

// Caller is who makes a request, as the verified token says. It holds no token.
type Caller struct {
	// Person is the sub of the token: the person, or with a person's own token possibly a workload.
	Person string `json:"sub"`
	// Agent is act.sub: the client of the agent that acts for the person. Empty in a token that is no agent's, which
	// does not say that a person is at the keyboard.
	Agent string `json:"agent,omitempty"`
	// Client is client_id: who asked sluis for this token, the agent itself or a server in front.
	Client string `json:"client_id"`
	// Session is sid.
	Session string `json:"sid,omitempty"`
	// Scopes is what the person allowed the agent. A token without an agent has none.
	Scopes []string `json:"scopes,omitempty"`
	// Groups is what the person may do at this server.
	Groups []string `json:"groups,omitempty"`
	// AuthTime is when the person signed in, or zero.
	AuthTime time.Time `json:"auth_time,omitzero"`
	// ACR and AMR say how the person signed in.
	ACR string   `json:"acr,omitempty"`
	AMR []string `json:"amr,omitempty"`
	// Expires is the exp of the token.
	Expires time.Time `json:"exp"`
}

func (c Caller) clone() Caller {
	c.Scopes, c.Groups, c.AMR = slices.Clone(c.Scopes), slices.Clone(c.Groups), slices.Clone(c.AMR)
	return c
}

type callerKey struct{}

// principal is what [Server.Protect] puts in the context of a request.
type principal struct {
	caller   Caller
	audience string
	// token reads the token that was sent. It is a function so that no printed or encoded form of the context shows
	// the token. Only the exchange of this package calls it.
	token func() string
}

func principalOf(ctx context.Context) (*principal, bool) {
	p, ok := ctx.Value(callerKey{}).(*principal)
	return p, ok
}

// CallerFrom is the caller of the request of this context. It is there only behind [Server.Protect].
func CallerFrom(ctx context.Context) (Caller, bool) {
	p, ok := principalOf(ctx)
	if !ok {
		return Caller{}, false
	}
	return p.caller.clone(), true
}

// ErrNoCaller is the error of a context that no [Server.Protect] made.
var ErrNoCaller = errors.New("resource: the context has no caller")

// ScopeError says that the caller's token does not carry a scope that is needed.
type ScopeError struct {
	// Scopes are all the scopes that were needed.
	Scopes []string
}

func (e *ScopeError) Error() string {
	return "resource: the caller needs the scope " + strings.Join(e.Scopes, " ")
}

// Require holds that the caller's token carries every one of these scopes. It returns [ErrNoCaller] without a caller and
// a [ScopeError] when a scope is missing. A person's own token has no scope, so it has none of them: a tool that a
// person may use with their own token looks at [Caller.Agent] first.
func Require(ctx context.Context, scopes ...string) error {
	p, ok := principalOf(ctx)
	if !ok {
		return ErrNoCaller
	}
	for _, want := range scopes {
		if !slices.Contains(p.caller.Scopes, want) {
			return &ScopeError{Scopes: slices.Clone(scopes)}
		}
	}
	return nil
}
