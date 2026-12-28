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

// The server in front of another (ADR 0097): the database of the local installation, for which the agent's token is made,
// and the server behind it. The key of the front is made by this run, in memory, and only its public half is declared, in
// the run's copy of the InstallationClient document (see assertion.go). The policy of the local installation names the
// pair.
const behindID = "example-behind"

// front is the database of the local installation as a server in front: it has the key of this run.
type front struct {
	s        *session
	endpoint string
	signer   jose.Signer
}

// declareFront gives example-db a key and waits until the services take its assertion. The returned function puts the
// committed document back.
func (s *session) declareFront(ctx context.Context, endpoint string) (*front, func(), error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", keyedKid))
	if err != nil {
		return nil, nil, err
	}
	file := filepath.Join(s.cfg.root, ".cache", "local", "installation-client.json")
	err = declaration(s.cfg, file, &key.PublicKey, func(clients map[string]any, jwk map[string]any) error {
		db, ok := clients[audience].(map[string]any)
		if !ok {
			return errors.New("the local installation declares no " + audience)
		}
		db["keys"] = []any{jwk}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	restore := func() {
		_ = os.Remove(file)
		if err := s.cfg.reseed(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "the run's own InstallationClient document could not be put back:", err)
		}
	}
	if err := s.cfg.reseed(ctx); err != nil {
		restore()
		return nil, nil, err
	}
	f := &front{s: s, endpoint: endpoint, signer: signer}
	// Until the services have read the document again, the assertion authenticates nobody.
	for deadline := time.Now().Add(keyedWait); ; time.Sleep(time.Second) {
		status, out, err := f.exchange(ctx, "none")
		if err == nil && status == http.StatusBadRequest && out["error"] == "invalid_request" {
			return f, restore, nil
		}
		if !time.Now().Before(deadline) {
			restore()
			return nil, nil, fmt.Errorf("the key of %s was not known within %s: status %d error %v: %w", audience, keyedWait, status, out["error"], err)
		}
	}
}

// exchange asks, as the front with a new assertion, for a token for the server behind in exchange for the subject token.
func (f *front) exchange(ctx context.Context, subject string) (int, map[string]any, error) {
	form, err := assertionForm(f.signer, audience, url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {subject},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"audience":           {behindID},
	})
	if err != nil {
		return 0, nil, err
	}
	status, b, err := f.s.post(ctx, f.endpoint, form)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return status, out, err
}

// served exchanges an agent's token and holds the new one to its form; the new token is no subject of another exchange.
func (f *front) served(ctx context.Context, subject string, jwks *jose.JSONWebKeySet) error {
	status, out, err := f.exchange(ctx, subject)
	at, _ := out["access_token"].(string)
	if err != nil || status != http.StatusOK || at == "" {
		return fmt.Errorf("the exchange of the agent's token answered %d error %v: %w", status, out["error"], err)
	}
	if _, err := verifyToken(at, jwks); err != nil {
		return fmt.Errorf("the token for %s: %w", behindID, err)
	}
	_, claims, err := parseToken(at)
	if err != nil {
		return err
	}
	_, of, err := parseToken(subject)
	if err != nil {
		return err
	}
	act, _ := claims["act"].(map[string]any)
	if claims["aud"] != behindID || claims["client_id"] != audience || act["sub"] != agentID || len(act) != 1 ||
		claims["sub"] != of["sub"] || claims["sid"] != of["sid"] || claims["scope"] != "example.read" || out["scope"] != "example.read" {
		return fmt.Errorf("the new token has aud %v, client_id %v, act %v and scope %v", claims["aud"], claims["client_id"], claims["act"], claims["scope"])
	}
	if life, _ := out["expires_in"].(float64); life <= 0 || life > 300 || out["refresh_token"] != nil {
		return fmt.Errorf("expires_in %v, a refresh token: %v", out["expires_in"], out["refresh_token"] != nil)
	}
	return f.refused(ctx, at, "the token that the exchange gave")
}

// refused holds that the exchange of the subject gives no token.
func (f *front) refused(ctx context.Context, subject, what string) error {
	status, out, err := f.exchange(ctx, subject)
	if err != nil || status != http.StatusBadRequest || out["error"] != "invalid_request" || out["access_token"] != nil {
		return fmt.Errorf("the exchange of %s answered %d error %v, want 400 invalid_request: %w", what, status, out["error"], err)
	}
	return nil
}
