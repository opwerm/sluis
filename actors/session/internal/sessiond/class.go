package sessiond

import (
	"context"
	"errors"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/store"
)

// humanSessions says whether the client's sessions are a person's own (ADR 0018, "The classes"): a client that declares no
// class, or `human`. It is the one gate of every way a person's code or session chain comes to be. An `agent` client is
// refused everywhere but at the consent page, the redemption of its code (agent_token.go) and the refresh of the session that
// this began (refresh_class.go), and any word this build does not know is refused everywhere.
func humanSessions(cl *configv2alpha1.InstallationClient) bool {
	c := cl.GetSessionClass()
	return c == "" || c == chainClassHuman
}

// mayApprove says whether the client that asked for a device code may still be given a person's session. The declaration may
// have changed since the codes were issued, or gone.
func (s *Service) mayApprove(ctx context.Context, clientID string) (bool, error) {
	cl, err := s.opts.Config.Client(ctx, clientID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, unavailable("client", err)
	}
	return humanSessions(cl), nil
}
