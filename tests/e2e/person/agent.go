package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/go-jose/go-jose/v4"
)

// The agent client that the local installation declares (tests/installations/local/config).
const agentID = "example-agent"

// consentPath is where the consent page posts its answer.
const consentPath = "/login/agent-consent"

var refreshRE = regexp.MustCompile(`content="0;url=([^"]+)"`)

// agent is the sign-in of an agent client (ADR 0100): the person, who has a session in the browser and may use the client,
// is shown the consent page and denies, and the program is told access_denied and gets no code. Shown again, the person
// allows both scopes, the program redeems the code for the first token of an agent session, the page of the person's
// sign-ins lists it, and the person ends it there. The refresh of such a session is not built.
func (s *session) agent(ctx context.Context, jwks *jose.JSONWebKeySet) error {
	a, back, err := s.consent(ctx, "deny")
	if err != nil {
		return err
	}
	if q := back.Query(); q.Get("error") != "access_denied" || q.Get("code") != "" {
		return fmt.Errorf("the client got error %q and code %q, want access_denied and no code", q.Get("error"), q.Get("code"))
	}
	status, b, err := s.post(ctx, a.token, url.Values{"grant_type": {"authorization_code"}, "code": {"none"},
		"redirect_uri": {a.redirect}, "code_verifier": {a.verifier}, "client_id": {agentID}})
	if err != nil || status != http.StatusBadRequest || !strings.Contains(string(b), "invalid_grant") {
		return fmt.Errorf("the token endpoint answered %d %s, want 400 invalid_grant: %w", status, b, err)
	}
	fmt.Println("agent client:  " + agentID + " is shown the consent page, Deny answers access_denied and gives no code")

	a, back, err = s.consent(ctx, "allow")
	if err != nil {
		return err
	}
	code := back.Query().Get("code")
	if code == "" {
		return fmt.Errorf("the answer to Allow holds no code (error %q)", back.Query().Get("error"))
	}
	status, b, err = s.post(ctx, a.token, url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {a.redirect}, "code_verifier": {a.verifier}, "client_id": {agentID}})
	var out map[string]any
	if err != nil || status != http.StatusOK || json.Unmarshal(b, &out) != nil {
		return fmt.Errorf("the redemption answered %d, want 200: %w", status, err)
	}
	if _, ok := out["id_token"]; ok {
		return errors.New("an agent got an ID token")
	}
	at, _ := out["access_token"].(string)
	rt, _ := out["refresh_token"].(string)
	if _, err := verifyToken(at, jwks); err != nil {
		return fmt.Errorf("the access token: %w", err)
	}
	_, claims, err := parseToken(at)
	if err != nil {
		return err
	}
	act, _ := claims["act"].(map[string]any)
	if claims["aud"] != audience || claims["client_id"] != agentID || act["sub"] != agentID || claims["scope"] != "example.read example.write" {
		return fmt.Errorf("the access token has aud %v, client_id %v, act %v and scope %v", claims["aud"], claims["client_id"], claims["act"], claims["scope"])
	}
	// A scope changes something, so the token lives 300 seconds at most.
	if life, _ := out["expires_in"].(float64); life <= 0 || life > 300 || rt == "" {
		return fmt.Errorf("expires_in %v, a refresh token: %v", out["expires_in"], rt != "")
	}
	userinfo, _, _, err := s.bearerCall(ctx, http.MethodGet, issuer+"/userinfo", "Bearer "+at)
	if err != nil || userinfo != http.StatusUnauthorized {
		return fmt.Errorf("UserInfo answered an agent's token %d, want 401: %w", userinfo, err)
	}
	status, b, err = s.post(ctx, a.token, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {agentID}})
	if err != nil || status != http.StatusBadRequest || !strings.Contains(string(b), "unauthorized_client") {
		return fmt.Errorf("the refresh answered %d %s, want 400 unauthorized_client: %w", status, b, err)
	}
	fmt.Println("agent session: Allow gives a code, redeemed for an access token with act and scope and no ID token; no refresh yet")

	shown, err := s.page(ctx, issuer+"/sessions")
	if err != nil {
		return fmt.Errorf("the page of sign-ins: %w", err)
	}
	if !strings.Contains(shown, `data-sluis-agent="true"`) {
		return errors.New("the page of sign-ins does not list the agent session")
	}
	// The newest agent session is the first of the list.
	after, err := s.sessionsAction(ctx, shown, "a0", "sessions")
	if err != nil {
		return err
	}
	if !strings.Contains(after, `data-sluis-note="agent-ended"`) {
		return errors.New("the page does not say that the agent session ended")
	}
	fmt.Println("agent session: listed on the page of the person's sign-ins and ended there")
	return nil
}

// consent asks for a sign-in of the agent client, answers the consent page with decision, both scopes chosen, and returns
// the request and where the page sends the browser.
func (s *session) consent(ctx context.Context, decision string) (*authRequest, *url.URL, error) {
	a, err := s.newAuthRequest(ctx, url.Values{"client_id": {agentID}, "resource": {dbResource}, "scope": {"openid example.read example.write"}})
	if err != nil {
		return nil, nil, err
	}
	// The sign-in ends at the page: the driver stops where its form posts to, and holds the page and its hidden fields.
	stop := s.driver.Stop
	s.driver.Stop = func(x *url.URL) bool { return x.Path == consentPath || stop(x) }
	at, err := s.driver.Authorize(ctx, a.url, s.creds)
	s.driver.Stop = stop
	if err != nil {
		return nil, nil, err
	}
	if at.Path != consentPath || s.driver.Last == nil || !strings.Contains(string(s.driver.Last.Body), `data-sluis-page="agent-consent"`) {
		return nil, nil, fmt.Errorf("the sign-in ended at %s and not at the consent page (error %q)", at.Path, at.Query().Get("error"))
	}
	fields := s.driver.Posted
	fields.Set("decision", decision)
	// The boxes of the page, in the order it offers them.
	fields.Set("s0", "example.read")
	fields.Set("s1", "example.write")
	res, body, err := s.browse(ctx, at.String(), fields)
	if err != nil {
		return nil, nil, err
	}
	m := refreshRE.FindStringSubmatch(body)
	if res.StatusCode != http.StatusOK || m == nil {
		return nil, nil, fmt.Errorf("the answer of the page answered %d, not the way back to the program", res.StatusCode)
	}
	back, err := url.Parse(html.UnescapeString(m[1]))
	if err != nil {
		return nil, nil, errors.New("the way back to the program is not a URL")
	}
	if back.Query().Get("state") != a.state {
		return nil, nil, errors.New("the redirect carries another state")
	}
	return a, back, nil
}
