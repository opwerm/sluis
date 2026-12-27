package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-jose/go-jose/v4"
)

// The resources that the local installation's example-db declares (tests/installations/local/config): alice may use the
// first, and lacks the grant that the second requires.
const (
	dbResource      = "https://db.example.test/"
	dbAdminResource = "https://db.example.test/admin"
)

// resource is a sign-in that names a declared resource (RFC 8707, ADR 0021 "Resources"): the access token is for the
// resource client and names sluis-cli as the client that asked, a refresh issues the same again, and a resource that is
// not declared, or that the person is not entitled to, gives no code.
//
// verifies: REQ-TOKEN-021
func (s *session) resource(ctx context.Context, jwks *jose.JSONWebKeySet) error {
	// authorize signs in for a resource in the browser that has its session, and returns what came back to the client.
	authorize := func(uri string) (*authRequest, url.Values, error) {
		a, err := s.newAuthRequest(ctx, url.Values{"resource": {uri}})
		if err != nil {
			return nil, nil, err
		}
		back, err := s.driver.Authorize(ctx, a.url, s.creds)
		if err != nil {
			return nil, nil, err
		}
		if back.Query().Get("state") != a.state {
			return nil, nil, errors.New("the redirect carries another state")
		}
		return a, back.Query(), nil
	}
	// tokens asks the token endpoint and checks the pair of tokens of a sign-in for the resource.
	tokens := func(endpoint string, form url.Values) (map[string]any, error) {
		status, b, err := s.post(ctx, endpoint, form)
		if err != nil {
			return nil, err
		}
		var out map[string]any
		if status != http.StatusOK || json.Unmarshal(b, &out) != nil {
			return nil, fmt.Errorf("the token endpoint answered %d %s", status, b)
		}
		at, _ := out["access_token"].(string)
		idt, _ := out["id_token"].(string)
		hdr, claims, err := parseToken(at)
		if err != nil {
			return nil, err
		}
		if _, err := verifyToken(at, jwks); err != nil {
			return nil, fmt.Errorf("the access token: %w", err)
		}
		_, id, err := parseToken(idt)
		if err != nil {
			return nil, err
		}
		if claims["aud"] != audience || claims["client_id"] != cliID {
			return nil, fmt.Errorf("the access token has aud %v and client_id %v, want %s and %s", claims["aud"], claims["client_id"], audience, cliID)
		}
		if id["aud"] != cliID {
			return nil, fmt.Errorf("the ID token has aud %v, want %s", id["aud"], cliID)
		}
		for _, c := range []map[string]any{claims, id} {
			raw, err := json.Marshal(c)
			if err != nil || strings.Contains(string(raw), "db.example.test") {
				return nil, errors.New("a token holds the resource's URI")
			}
		}
		printToken(hdr, claims)
		return out, nil
	}

	a, q, err := authorize(dbResource)
	if err != nil {
		return err
	}
	if q.Get("code") == "" {
		return fmt.Errorf("the sign-in for the resource got error %q and no code", q.Get("error"))
	}
	first, err := tokens(a.token, url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")},
		"redirect_uri": {a.redirect}, "code_verifier": {a.verifier}, "client_id": {cliID}, "resource": {dbResource}})
	if err != nil {
		return err
	}
	rt, _ := first["refresh_token"].(string)
	refresh := func(token string) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {cliID}}
	}
	// Another resource than the chain's is refused, and costs the chain nothing.
	other := refresh(rt)
	other.Set("resource", dbAdminResource)
	status, b, err := s.post(ctx, a.token, other)
	if err != nil || status != http.StatusBadRequest || !strings.Contains(string(b), "invalid_target") {
		return fmt.Errorf("a refresh for another resource answered %d %s, want 400 invalid_target: %w", status, b, err)
	}
	if _, err := tokens(a.token, refresh(rt)); err != nil {
		return fmt.Errorf("the refresh: %w", err)
	}
	for _, c := range []struct{ name, uri, want string }{
		{"a resource that is not declared", "https://other.example.test/", "invalid_target"},
		{"a resource the person is not entitled to", dbAdminResource, "access_denied"},
	} {
		_, q, err := authorize(c.uri)
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		if q.Get("error") != c.want || q.Get("code") != "" {
			return fmt.Errorf("%s: the client got error %q and code %q, want %s and no code", c.name, q.Get("error"), q.Get("code"), c.want)
		}
		fmt.Printf("%s: error=%s at the client's redirect, no code\n", c.name, c.want)
	}
	fmt.Println("resource:      the access token is for " + audience + ", asked by " + cliID + "; the ID token is for " + cliID)
	return nil
}
