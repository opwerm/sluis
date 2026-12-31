// The smoke of a program's storage key (ADR 0107): `just local-program-key-smoke`. Nobody signs in. The run makes a key of
// its own and declares it as the key of a Kubernetes cluster in ExchangeTrust, adds the rule that lets one service account of
// that cluster have the target example-cache, and asks /credentials/example-cache through entry with a token that it signs as
// that cluster would. The answer is checked here, with the parent key that `local-up` made up for this run: Cloudflare is not
// called, and no real account or bucket is involved. The run's own ExchangeTrust and policy are put back.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	programCluster = "smoke"
	programIssuer  = "https://kubernetes.smoke.test"
	programTarget  = "example-cache" // tests/installations/local/config/installation-minter-target.json
	programAccount = "0123456789abcdef0123456789abcdef"
)

// programRule lets one service account of the run's cluster have the target.
const programRule = `
@id("smoke-program-key")
permit (principal is Workload, action == Action::"credential.mint", resource == MintTarget::"` + programTarget + `")
when {
  principal has cluster && principal.cluster == "` + programCluster + `" &&
  principal has namespace && principal.namespace == "storage" &&
  principal has service_account && principal.service_account == "backups"
};
`

var programWanted = []string{"entry.credentials", "exchange.key", "cloudflare.key", "exchange.refused"}

var b64raw = base64.RawURLEncoding

// keyAnswer is the answer of the container credentials endpoint, as an AWS SDK reads it.
type keyAnswer struct {
	ID      string `json:"AccessKeyId"`
	Secret  string `json:"SecretAccessKey"`
	Token   string `json:"Token"`
	Expires string `json:"Expiration"`
}

// verifies: REQ-EXCH-044
func programKeySmoke() error {
	if remote {
		return errors.New("the program key smoke runs against the local installation only")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if err := cfg.requireHealthy(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	state := filepath.Join(cfg.root, ".cache", "local")
	raw, err := os.ReadFile(filepath.Join(state, "minter-parent")) //nolint:gosec // the made-up parent key of this run
	if err != nil {
		return fmt.Errorf("the run has no parent key; run `just local-up` again: %w", err)
	}
	var parent struct {
		ID     string `json:"access_key_id"`
		Secret string `json:"secret_access_key"`
	}
	if err := json.Unmarshal(raw, &parent); err != nil {
		return errors.New("the parent key of the run is no JSON object")
	}

	logCopy, err := os.MkdirTemp("", "person-key-log-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(logCopy) }()
	if err := os.Chmod(logCopy, 0o755); err != nil { //nolint:gosec // the indexer's uid must enter the copy
		return err
	}
	var from int64
	if err := cfg.copyLog(logCopy); err == nil {
		if from, err = logSize(logCopy); err != nil {
			return err
		}
	}

	fmt.Println("== 1. a cluster of the run's own in ExchangeTrust, and a rule for one of its service accounts")
	cluster, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	trust, err := programTrust(cluster)
	if err != nil {
		return err
	}
	rules, err := os.ReadFile(filepath.Join(cfg.root, "tests", "installations", "local", "config", "policy.cedar"))
	if err != nil {
		return err
	}
	overrides := map[string][]byte{"exchange-trust.json": trust, "policy.cedar": append(rules, programRule...)}
	defer func() {
		for name := range overrides {
			_ = os.Remove(filepath.Join(state, name))
		}
		if err := cfg.reseed(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "the run's own ExchangeTrust and policy could not be put back:", err)
		}
	}()
	for name, content := range overrides {
		if err := os.WriteFile(filepath.Join(state, name), content, 0o600); err != nil {
			return err
		}
	}
	if err := cfg.reseed(ctx); err != nil {
		return err
	}

	fmt.Println("== 2. a key through entry for the token of the cluster")
	token, err := programToken(cluster, "backups")
	if err != nil {
		return err
	}
	client := cfg.httpClient()
	var status int
	var answer keyAnswer
	// store@ and policy take a moment to read what changed.
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(2 * time.Second) {
		status, answer, err = askKey(ctx, client, token)
		if err == nil && status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("no key within 90 s: %w", err)
			}
			return fmt.Errorf("no key within 90 s: status %d; the audit log says why", status)
		}
	}
	if err := checkKey(answer, parent.ID, parent.Secret); err != nil {
		return err
	}
	fmt.Println("the key is signed with the parent key, for the bucket, the prefix and the access of the target, for one hour")

	fmt.Println("== 3. no key for another service account, and none for a token of another signer")
	for name, ask := range map[string]struct {
		signer  *ecdsa.PrivateKey
		account string
	}{"another service account": {cluster, "photos"}, "another signer": {other, "backups"}} {
		token, err := programToken(ask.signer, ask.account)
		if err != nil {
			return err
		}
		status, answer, err := askKey(ctx, client, token)
		if err != nil {
			return err
		}
		if status != http.StatusForbidden || answer.Token != "" {
			return fmt.Errorf("%s: status %d, want 403 and no key", name, status)
		}
		fmt.Printf("%s: 403\n", name)
	}
	return auditTrail(cfg, logCopy, from, programWanted, "the program key smoke passed")
}

// programTrust is an ExchangeTrust that declares the public key of the run's cluster.
func programTrust(k *ecdsa.PrivateKey) ([]byte, error) {
	point, err := k.PublicKey.Bytes() // 0x04, X, Y
	if err != nil {
		return nil, err
	}
	doc, err := json.MarshalIndent(map[string]any{"default": map[string]any{"issuers": []any{map[string]any{
		"issuer": programIssuer, "audiences": []string{issuer}, "proof_kind": "k8s-sa-token", "cluster": programCluster,
		"keys": []any{map[string]any{
			"kid": "smoke", "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
			"x": b64raw.EncodeToString(point[1:33]), "y": b64raw.EncodeToString(point[33:]),
		}},
	}}}}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(doc, '\n'), nil
}

// programToken is a projected ServiceAccount token as the cluster would sign it, good for ten minutes.
func programToken(k *ecdsa.PrivateKey, account string) (string, error) {
	now := time.Now()
	jti, err := randomB64(16)
	if err != nil {
		return "", err
	}
	header, err := json.Marshal(map[string]any{"alg": "ES256", "kid": "smoke", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"iss": programIssuer, "sub": "system:serviceaccount:storage:" + account, "aud": []string{issuer}, "jti": jti,
		"iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"kubernetes.io": map[string]any{
			"namespace":      "storage",
			"serviceaccount": map[string]any{"name": account, "uid": "6b2f4b0e-0a53-4a55-9a5e-1d8b1d2c7f10"},
			"pod":            map[string]any{"name": account + "-0", "uid": "0c8e3f3c-7a55-4f0e-8f39-5f0a4c1a9b11"},
		},
	})
	if err != nil {
		return "", err
	}
	message := b64raw.EncodeToString(header) + "." + b64raw.EncodeToString(claims)
	digest := sha256.Sum256([]byte(message))
	r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
	if err != nil {
		return "", err
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return message + "." + b64raw.EncodeToString(signature), nil
}

// askKey asks as an AWS SDK does: a GET with the token as the header and no word before it.
func askKey(ctx context.Context, c *http.Client, token string) (int, keyAnswer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/credentials/"+programTarget, nil)
	if err != nil {
		return 0, keyAnswer{}, err
	}
	req.Header.Set("Authorization", token)
	res, err := c.Do(req)
	if err != nil {
		return 0, keyAnswer{}, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if err != nil {
		return 0, keyAnswer{}, err
	}
	var a keyAnswer
	if res.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &a); err != nil {
			return res.StatusCode, a, errors.New("the answer is no JSON object")
		}
	}
	return res.StatusCode, a, nil
}

// checkKey checks a key as R2 would, from Cloudflare's description of a key that is signed locally: the session token is
// "jwt/" and a JWT that the parent's secret signed, and the secret access key is the SHA-256 of that JWT. It prints nothing
// of the key.
func checkKey(a keyAnswer, parentID, parentSecret string) error {
	decoded, err := base64.StdEncoding.DecodeString(a.Token)
	if err != nil {
		return errors.New("the session token is not base64")
	}
	jwt, ok := strings.CutPrefix(string(decoded), "jwt/")
	parts := strings.Split(jwt, ".")
	if !ok || len(parts) != 3 {
		return errors.New("the session token holds no JWT")
	}
	h := hmac.New(sha256.New, []byte(parentSecret))
	h.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal([]byte(parts[2]), []byte(b64raw.EncodeToString(h.Sum(nil)))) {
		return errors.New("the parent key did not sign the session token")
	}
	sum := sha256.Sum256([]byte(jwt))
	if a.ID != parentID || a.Secret != hex.EncodeToString(sum[:]) {
		return errors.New("the access key id or the secret access key is not the one of this session token")
	}
	body, err := b64raw.DecodeString(parts[1])
	if err != nil {
		return errors.New("the claims are not base64url")
	}
	var c struct {
		Bucket string `json:"bucket"`
		Scope  string `json:"scope"`
		Paths  struct {
			Prefixes []string `json:"prefixPaths"`
		} `json:"paths"`
		Subject string `json:"sub"`
		Issuer  string `json:"iss"`
		Aud     string `json:"aud"`
		Issued  int64  `json:"iat"`
		Expires int64  `json:"exp"`
	}
	if err := json.Unmarshal(body, &c); err != nil {
		return errors.New("the claims are no JSON object")
	}
	switch {
	case c.Bucket != "example-cache" || c.Scope != "object-read-write" || !slices.Equal(c.Paths.Prefixes, []string{"linux/"}):
		return fmt.Errorf("the key is for bucket %q, scope %q, prefixes %q", c.Bucket, c.Scope, c.Paths.Prefixes)
	case c.Subject != programAccount || c.Issuer != parentID || c.Aud != programAccount+".r2.cloudflarestorage.com":
		return errors.New("the account, the parent key or the address in the claims is not the target's")
	case c.Expires-c.Issued != 3600 || a.Expires != time.Unix(c.Expires, 0).UTC().Format(time.RFC3339):
		return fmt.Errorf("the key lives %d s and says %s", c.Expires-c.Issued, a.Expires)
	}
	return nil
}
