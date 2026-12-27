package main

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// The agent client that the local installation declares (tests/installations/local/config).
const agentID = "example-agent"

// consentPath is where the consent page posts its answer.
const consentPath = "/login/agent-consent"

var refreshRE = regexp.MustCompile(`content="0;url=([^"]+)"`)

// agent is the sign-in of an agent client (ADR 0100): the person, who has a session in the browser and may use the client,
// is shown the consent page and denies, and the program is told access_denied and gets no code. The token endpoint
// refuses the client: no agent session is built.
func (s *session) agent(ctx context.Context) error {
	a, err := s.newAuthRequest(ctx, url.Values{"client_id": {agentID}, "resource": {dbResource}, "scope": {"openid example.read example.write"}})
	if err != nil {
		return err
	}
	// The sign-in ends at the page: the driver stops where its form posts to, and holds the page and its hidden fields.
	stop := s.driver.Stop
	s.driver.Stop = func(x *url.URL) bool { return x.Path == consentPath || stop(x) }
	at, err := s.driver.Authorize(ctx, a.url, s.creds)
	s.driver.Stop = stop
	if err != nil {
		return err
	}
	if at.Path != consentPath || s.driver.Last == nil || !strings.Contains(string(s.driver.Last.Body), `data-sluis-page="agent-consent"`) {
		return fmt.Errorf("the sign-in ended at %s and not at the consent page (error %q)", at.Path, at.Query().Get("error"))
	}
	fields := s.driver.Posted
	fields.Set("decision", "deny")
	res, body, err := s.browse(ctx, at.String(), fields)
	if err != nil {
		return err
	}
	m := refreshRE.FindStringSubmatch(body)
	if res.StatusCode != http.StatusOK || m == nil {
		return fmt.Errorf("the answer of the page answered %d, not the way back to the program", res.StatusCode)
	}
	back, err := url.Parse(html.UnescapeString(m[1]))
	if err != nil {
		return errors.New("the way back to the program is not a URL")
	}
	q := back.Query()
	if q.Get("state") != a.state {
		return errors.New("the redirect carries another state")
	}
	if q.Get("error") != "access_denied" || q.Get("code") != "" {
		return fmt.Errorf("the client got error %q and code %q, want access_denied and no code", q.Get("error"), q.Get("code"))
	}
	status, b, err := s.post(ctx, a.token, url.Values{"grant_type": {"authorization_code"}, "code": {"none"},
		"redirect_uri": {a.redirect}, "code_verifier": {a.verifier}, "client_id": {agentID}})
	if err != nil || status != http.StatusBadRequest || !strings.Contains(string(b), "unauthorized_client") {
		return fmt.Errorf("the token endpoint answered %d %s, want 400 unauthorized_client: %w", status, b, err)
	}
	fmt.Println("agent client:  " + agentID + " is shown the consent page, Deny answers access_denied, and the token endpoint refuses it")
	return nil
}
