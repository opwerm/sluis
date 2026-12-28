package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"

	"sluis.id/sdk/resource"
)

// The server in front of another (ADR 0097): the database of the local installation, for which the agent's token is made,
// and the server behind it. The key of the front is made by this run, in memory, and only its public half is declared, in
// the run's copy of the InstallationClient document (see assertion.go). The policy of the local installation names the
// pair.
const behindID = "example-behind"

// front is the database of the local installation as a server in front: it has the key of this run. It makes its exchange
// with the library of a resource server (sluis.id/sdk/resource), and the refusals that the library would stop itself go to
// sluis by hand.
type front struct {
	s        *session
	endpoint string
	signer   jose.Signer
	key      *ecdsa.PrivateKey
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
	f := &front{s: s, endpoint: endpoint, signer: signer, key: key}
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

// served takes the agent's token as the server in front does, exchanges it, and takes the new one as the server behind
// does, both with the library; the new token is no subject of another exchange.
func (f *front) served(ctx context.Context, subject string) error {
	answer := &lastAnswer{base: f.s.hc.Transport}
	hc := *f.s.hc
	hc.Transport = answer
	exchanger, err := resource.NewExchanger(resource.ExchangerConfig{
		Issuer: issuer, ClientID: audience, Key: f.key, KeyID: keyedKid, HTTPClient: &hc,
	})
	if err != nil {
		return err
	}
	defer exchanger.Close()
	source, err := exchanger.Source(behindID)
	if err != nil {
		return err
	}

	var at string
	var of resource.Caller
	err = f.through(ctx, resource.Endpoint{
		Resource: dbResource, ClientID: audience, Name: "Example database", Scopes: []string{"example.read", "example.write"},
	}, subject, func(ctx context.Context) error {
		of, _ = resource.CallerFrom(ctx)
		var err error
		at, err = source.Token(ctx)
		return err
	})
	if err != nil {
		return fmt.Errorf("the exchange of the agent's token: %w", err)
	}

	var c resource.Caller
	err = f.through(ctx, resource.Endpoint{
		Resource: "https://behind.example.test/", ClientID: behindID, Name: "Example server behind the database",
		Scopes: []string{"example.read"}, Required: []string{"example.read"}, Fronts: []string{audience},
	}, at, func(ctx context.Context) error {
		c, _ = resource.CallerFrom(ctx)
		return nil
	})
	if err != nil {
		return fmt.Errorf("the token for %s: %w", behindID, err)
	}
	if c.Client != audience || c.Agent != agentID || c.Person != of.Person || c.Session != of.Session ||
		!slices.Equal(c.Scopes, []string{"example.read"}) || c.Expires.After(time.Now().Add(300*time.Second)) {
		return fmt.Errorf("the new token has client_id %s, agent %s, scopes %v and ends at %s", c.Client, c.Agent, c.Scopes, c.Expires)
	}
	if answer.body["refresh_token"] != nil {
		return errors.New("the exchange gave a refresh token")
	}
	return f.refused(ctx, at, "the token that the exchange gave")
}

// through sends a request with the token to a server of this one endpoint and runs then with the context of the request,
// which is there only when the server took the token.
func (f *front) through(ctx context.Context, e resource.Endpoint, token string, then func(context.Context) error) error {
	var why resource.Reason
	server, err := resource.New(resource.Config{
		Issuer: issuer, Endpoints: []resource.Endpoint{e}, HTTPClient: f.s.hc,
		Refused: func(_ context.Context, r resource.Refusal) { why = r.Reason },
	})
	if err != nil {
		return err
	}
	defer server.Close()
	taken := false
	handler, err := server.Protect(e.ClientID, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		taken = true
		err = then(r.Context())
	}))
	if err != nil {
		return err
	}
	req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, e.Resource, nil)
	if reqErr != nil {
		return reqErr
	}
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if !taken {
		return fmt.Errorf("%s did not take the token: %d %s", e.ClientID, w.Code, why)
	}
	return err
}

// lastAnswer keeps the JSON body of the last answer of the token endpoint, to hold it to what the library does not read.
type lastAnswer struct {
	base http.RoundTripper
	body map[string]any
}

func (a *lastAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := a.base.RoundTrip(r)
	if err != nil || r.Method != http.MethodPost {
		return res, err
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	_ = res.Body.Close()
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(b))
	_ = json.Unmarshal(b, &a.body)
	return res, nil
}

// refused holds that the exchange of the subject gives no token.
func (f *front) refused(ctx context.Context, subject, what string) error {
	status, out, err := f.exchange(ctx, subject)
	if err != nil || status != http.StatusBadRequest || out["error"] != "invalid_request" || out["access_token"] != nil {
		return fmt.Errorf("the exchange of %s answered %d error %v, want 400 invalid_request: %w", what, status, out["error"], err)
	}
	return nil
}
