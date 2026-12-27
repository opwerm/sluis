package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// The agent client that the local installation declares (tests/installations/local/config).
const agentID = "example-agent"

// agent is the sign-in of an agent client (ADR 0018, "The classes"): no agent session is built, so the person, who has a
// session in the browser and may use the client, is sent back with a refusal and no code, and the token endpoint refuses
// the client too.
func (s *session) agent(ctx context.Context) error {
	a, err := s.newAuthRequest(ctx, url.Values{"client_id": {agentID}})
	if err != nil {
		return err
	}
	back, err := s.driver.Authorize(ctx, a.url, s.creds)
	if err != nil {
		return err
	}
	q := back.Query()
	if q.Get("state") != a.state {
		return errors.New("the redirect carries another state")
	}
	if q.Get("error") != "unauthorized_client" || q.Get("code") != "" {
		return fmt.Errorf("the client got error %q and code %q, want unauthorized_client and no code", q.Get("error"), q.Get("code"))
	}
	status, b, err := s.post(ctx, a.token, url.Values{"grant_type": {"authorization_code"}, "code": {"none"},
		"redirect_uri": {a.redirect}, "code_verifier": {a.verifier}, "client_id": {agentID}})
	if err != nil || status != http.StatusBadRequest || !strings.Contains(string(b), "unauthorized_client") {
		return fmt.Errorf("the token endpoint answered %d %s, want 400 unauthorized_client: %w", status, b, err)
	}
	fmt.Println("agent client:  " + agentID + " is refused with unauthorized_client, at the redirect and at the token endpoint")
	return nil
}
