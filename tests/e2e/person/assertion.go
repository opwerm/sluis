package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// A confidential client that authenticates by private_key_jwt (RFC 7523 section 2.2; REQ-CLIENT-054, REQ-CLIENT-058).
// Its key is made by this run, in memory: the private half is never written. The public half is declared in a copy of the
// run's InstallationClient document, which `local.sh reseed` loads in place of the committed one (config_source), as the
// backup smoke does with its BackupPlan; the committed document is put back afterwards.
const (
	keyedClient   = "example-keys"
	keyedRedirect = "https://app.local.test/callback"
	keyedKid      = "e2e-1"
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	keyedWait     = time.Minute
)

// keyedDeclaration writes the InstallationClient document with the keyed client added, holding the public key only.
func keyedDeclaration(cfg *config, file string, pub *ecdsa.PublicKey) error {
	return declaration(cfg, file, pub, func(clients, jwk map[string]any) error {
		clients[keyedClient] = map[string]any{"id": keyedClient, "kind": "confidential", "redirects": []string{keyedRedirect},
			"requires": []string{"dev:example-app:user"}, "keys": []any{jwk}}
		return nil
	})
}

// declaration writes the committed InstallationClient document to file, as edit changes it with the public key.
func declaration(cfg *config, file string, pub *ecdsa.PublicKey, edit func(clients, jwk map[string]any) error) error {
	raw, err := os.ReadFile(filepath.Join(cfg.root, "tests", "installations", "local", "config", "installation-client.json"))
	if err != nil {
		return err
	}
	var clients map[string]any
	if err := json.Unmarshal(raw, &clients); err != nil {
		return err
	}
	b, err := (&jose.JSONWebKey{Key: pub}).MarshalJSON()
	if err != nil {
		return err
	}
	var jwk map[string]any
	if err := json.Unmarshal(b, &jwk); err != nil {
		return err
	}
	jwk["kid"] = keyedKid
	if err := edit(clients, jwk); err != nil {
		return err
	}
	out, err := json.Marshal(clients)
	if err != nil {
		return err
	}
	return os.WriteFile(file, out, 0o644) //nolint:gosec // public keys only, read by the seeding container
}

// assertionForm adds to the parameters an assertion of the client, with a jti of its own.
func assertionForm(signer jose.Signer, client string, form url.Values) (url.Values, error) {
	jti, err := randomB64(18)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{"iss": client, "sub": client, "aud": issuer, "iat": now, "exp": now + 50, "jti": jti})
	if err != nil {
		return nil, err
	}
	jws, err := signer.Sign(claims)
	if err != nil {
		return nil, err
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		return nil, err
	}
	form.Set("client_assertion_type", assertionType)
	form.Set("client_assertion", compact)
	return form, nil
}

// assertionClient runs a keyed client through a code flow, a refresh, a revocation and, where the exchange service runs, an
// exchange of the person's sign-in token; each replayed assertion is refused.
func (s *session) assertionClient(ctx context.Context, loginAT string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", keyedKid))
	if err != nil {
		return err
	}
	file := filepath.Join(s.cfg.root, ".cache", "local", "installation-client.json")
	if err := keyedDeclaration(s.cfg, file, &key.PublicKey); err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(file)
		if err := s.cfg.reseed(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "the run's own InstallationClient document could not be put back:", err)
		}
	}()
	if err := s.cfg.reseed(ctx); err != nil {
		return err
	}
	var disc struct {
		Token      string `json:"token_endpoint"`
		Revocation string `json:"revocation_endpoint"`
	}
	if err := getJSON(ctx, s.hc, issuer+"/.well-known/openid-configuration", &disc); err != nil {
		return err
	}

	// send posts the parameters with a fresh assertion, and returns the form as sent, for a replay.
	send := func(endpoint string, form url.Values) (int, map[string]any, url.Values, error) {
		form, err := assertionForm(signer, keyedClient, form)
		if err != nil {
			return 0, nil, nil, err
		}
		status, b, err := s.post(ctx, endpoint, form)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return status, out, form, err
	}
	// replay sends a form again, which must be refused as any other failed authentication is.
	replay := func(endpoint string, form url.Values) error {
		status, b, err := s.post(ctx, endpoint, form)
		if err != nil {
			return err
		}
		var out map[string]any
		if status != http.StatusUnauthorized || json.Unmarshal(b, &out) != nil || out["error"] != "invalid_client" {
			return fmt.Errorf("a replayed assertion answered %d %v, want 401 invalid_client", status, out["error"])
		}
		return nil
	}

	// The services read the document again in their own time: until then the client is unknown, and refused.
	unknownToken := func() url.Values { return url.Values{"token": {"unknown"}} }
	for deadline := time.Now().Add(keyedWait); ; time.Sleep(time.Second) {
		status, out, _, err := send(disc.Revocation, unknownToken())
		if err == nil && status == http.StatusOK {
			break
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("the keyed client was not known within %s: status %d error %v: %w", keyedWait, status, out["error"], err)
		}
	}

	a, err := s.newAuthRequest(ctx, url.Values{"client_id": {keyedClient}, "redirect_uri": {keyedRedirect}})
	if err != nil {
		return err
	}
	stop := s.driver.Stop
	s.driver.Stop = func(x *url.URL) bool { return x.Hostname() == "app.local.test" }
	back, err := s.driver.Authorize(ctx, a.url, s.creds)
	s.driver.Stop = stop
	if err != nil {
		return err
	}
	if back.Query().Get("state") != a.state || back.Query().Get("code") == "" {
		return errors.New("the sign-in did not return a code for this state")
	}
	status, toks, sent, err := send(disc.Token, url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")},
		"redirect_uri": {keyedRedirect}, "code_verifier": {a.verifier}})
	rt, _ := toks["refresh_token"].(string)
	if err != nil || status != http.StatusOK || rt == "" {
		return fmt.Errorf("the code flow answered %d error %v: %w", status, toks["error"], err)
	}
	if err := replay(disc.Token, sent); err != nil {
		return fmt.Errorf("the code request again: %w", err)
	}

	status, toks, sent, err = send(disc.Token, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	next, _ := toks["refresh_token"].(string)
	if err != nil || status != http.StatusOK || next == "" {
		return fmt.Errorf("the refresh answered %d error %v: %w", status, toks["error"], err)
	}
	if err := replay(disc.Token, sent); err != nil {
		return fmt.Errorf("the refresh again: %w", err)
	}

	status, toks, sent, err = send(disc.Revocation, url.Values{"token": {next}})
	if err != nil || status != http.StatusOK {
		return fmt.Errorf("the revocation answered %d error %v: %w", status, toks["error"], err)
	}
	if err := replay(disc.Revocation, sent); err != nil {
		return fmt.Errorf("the revocation again: %w", err)
	}
	status, toks, _, err = send(disc.Token, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {next}})
	if err != nil || status != http.StatusBadRequest || toks["error"] != "invalid_grant" {
		return fmt.Errorf("the revoked token answered %d error %v, want 400 invalid_grant: %w", status, toks["error"], err)
	}

	exchanged := ""
	if exchangeRuns() {
		status, toks, sent, err = send(disc.Token, url.Values{
			"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"subject_token":      {loginAT},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
			"audience":           {audience},
		})
		if err != nil || status != http.StatusOK || toks["access_token"] == nil {
			return fmt.Errorf("the exchange answered %d error %v: %w", status, toks["error"], err)
		}
		if err := replay(disc.Token, sent); err != nil {
			return fmt.Errorf("the exchange again: %w", err)
		}
		exchanged = ", an exchange"
	}
	fmt.Println("private_key_jwt: a code flow, a refresh, a revocation" + exchanged + " by " + keyedClient + "; each replayed assertion is 401 invalid_client")
	return nil
}
