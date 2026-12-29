//go:build sluis_test

package exchanged_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

const (
	clusterIssuer = "https://k8s.example.com"
	backupsID     = "spiffe://dev.example.com/k8s/main/ns/storage/sa/backups"
)

// cluster signs ServiceAccount tokens as an API server does: RS256, with the keys that the trust entry holds.
type cluster struct{ key *rsa.PrivateKey }

func newCluster(t *testing.T) *cluster {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &cluster{key: k}
}

// entry is the trust entry of the cluster, with its key in the configuration.
func (c *cluster) entry() *configv2alpha1.TrustedIssuer {
	enc := base64.RawURLEncoding.EncodeToString
	return &configv2alpha1.TrustedIssuer{
		Issuer: clusterIssuer, Audiences: []string{testIssuer}, ProofKind: "k8s-sa-token", Cluster: "main",
		Keys: []*configv2alpha1.TrustedKey{{
			Kid: "k1", Kty: "RSA", N: enc(c.key.N.Bytes()), E: enc(big.NewInt(int64(c.key.E)).Bytes()), Alg: "RS256", Use: "sig",
		}},
	}
}

func (c *cluster) trust() *configv2alpha1.ExchangeTrust {
	return &configv2alpha1.ExchangeTrust{Issuers: []*configv2alpha1.TrustedIssuer{c.entry()}}
}

// k8sClaims are the claims of a projected token as Kubernetes 1.36 writes them, changed by over: a name with a dot is a
// member of `kubernetes.io`, and nil takes the claim away.
func k8sClaims(over map[string]any) map[string]any {
	in := map[string]any{
		"namespace": "storage", "serviceaccount": map[string]any{"name": "backups", "uid": "6b2f4b0e-0a53-4a55-9a5e-1d8b1d2c7f10"},
		"pod":  map[string]any{"name": "backups-7d9c-x2x4z", "uid": "0c8e3f3c-7a55-4f0e-8f39-5f0a4c1a9b11"},
		"node": map[string]any{"name": "node-1", "uid": "f0a4c1a9-7a55-4f0e-8f39-0c8e3f3c5f0a"},
	}
	m := map[string]any{
		"iss": clusterIssuer, "sub": "system:serviceaccount:storage:backups", "aud": []string{testIssuer}, "jti": "pod-token-1",
		"iat": t0.Add(-time.Minute).Unix(), "nbf": t0.Add(-time.Minute).Unix(), "exp": t0.Add(59 * time.Minute).Unix(),
		"kubernetes.io": in,
	}
	for k, v := range over {
		at := m
		if name, ok := strings.CutPrefix(k, "k8s."); ok {
			at, k = in, name
		}
		if v == nil {
			delete(at, k)
		} else {
			at[k] = v
		}
	}
	return m
}

func (c *cluster) sign(t *testing.T, kid string, claims map[string]any) string {
	t.Helper()
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return c.signRaw(t, kid, b)
}

func (c *cluster) signRaw(t *testing.T, kid string, b []byte) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: &jose.JSONWebKey{Key: c.key, KeyID: kid}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := s.Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func k8sBoundary() *configv2alpha1.Boundary {
	b := devBoundary()
	b.TrustDomain = "dev.example.com"
	return b
}

// verifies: REQ-WORKLOAD-002, REQ-WORKLOAD-009, REQ-WORKLOAD-008
func TestAPodShowsItsTokenAgainAndAgainAndNothingIsFetchedOrMarked(t *testing.T) {
	c := newCluster(t)
	e := newEnv(t, envOptions{trust: c.trust()})
	v := e.verifier()
	token := c.sign(t, "k1", k8sClaims(nil))
	for range 3 {
		s, err := v.Verify(context.Background(), token, k8sBoundary())
		if err != nil {
			t.Fatal(err)
		}
		w := s.K8s
		if s.Kind != "k8s-sa-token" || w == nil {
			t.Fatalf("subject = %+v", s)
		}
		if w.ID != backupsID || w.Cluster != "main" || w.Namespace != "storage" || w.ServiceAccount != "backups" {
			t.Errorf("workload = %+v", w)
		}
		if w.Pod != "backups-7d9c-x2x4z" || w.PodUID != "0c8e3f3c-7a55-4f0e-8f39-5f0a4c1a9b11" {
			t.Errorf("pod = %q %q", w.Pod, w.PodUID)
		}
	}
	// No mark of a use, and no cached key set: the keys stand in the configuration.
	if e.store.writes != 0 {
		t.Errorf("the store was written %d times", e.store.writes)
	}
}

// verifies: REQ-WORKLOAD-010
func TestAKubernetesTokenIsForSluisAloneLivesAnHourAtMostAndNamesItsPod(t *testing.T) {
	c := newCluster(t)
	e := newEnv(t, envOptions{trust: c.trust()})
	v := e.verifier()
	pod := func(name, uid string) map[string]any { return map[string]any{"name": name, "uid": uid} }
	cases := []struct {
		name   string
		over   map[string]any
		reason string // "" is accepted
		named  bool   // the refusal names the workload
	}{
		{"an audience that is a string", map[string]any{"aud": testIssuer}, "", true},
		{"a life of an hour", nil, "", true},
		{"a second audience", map[string]any{"aud": []string{testIssuer, "https://kubernetes.default.svc"}}, "token_audience", true},
		{"the same audience twice", map[string]any{"aud": []string{testIssuer, testIssuer}}, "token_audience", true},
		{"another audience", map[string]any{"aud": []string{"https://kubernetes.default.svc"}}, "token_audience", true},
		{"an empty list of audiences", map[string]any{"aud": []string{}}, "token_audience", true},
		{"no audience", map[string]any{"aud": nil}, "token_audience", true},
		{"a second more than an hour", map[string]any{"exp": t0.Add(59*time.Minute + time.Second).Unix()}, "token_life", true},
		{"a year, as the API server gives with extended tokens", map[string]any{"exp": t0.AddDate(1, 0, 0).Unix()}, "token_life", true},
		{"no iat", map[string]any{"iat": nil}, "token_life", true},
		{"no exp", map[string]any{"exp": nil}, "claims", true},
		{"expired", map[string]any{"iat": t0.Add(-time.Hour).Unix(), "exp": t0.Unix()}, "expired", true},
		{"issued in the future", map[string]any{"iat": t0.Add(time.Minute).Unix()}, "claims", true},
		{"not yet valid", map[string]any{"nbf": t0.Add(time.Minute).Unix()}, "claims", true},
		{"a pod name that no pod has", map[string]any{"k8s.pod": pod("a b", "0c8e3f3c")}, "claims", false},
		{"a pod name that is too long", map[string]any{"k8s.pod": pod(strings.Repeat("a", 254), "0c8e3f3c")}, "claims", false},
		{"a pod uid that is no uid", map[string]any{"k8s.pod": pod("backups", "a/b")}, "claims", false},
		{"a second audience in another spelling", map[string]any{"aud": []string{testIssuer, "other"}, "AUD": testIssuer}, "claims", false},
		{"a second pod in another spelling", map[string]any{"k8s.POD": pod("other", "0c8e3f3c")}, "claims", false},
		{"no pod", map[string]any{"k8s.pod": nil}, "not_bound", false},
		{"a pod without a uid", map[string]any{"k8s.pod": pod("backups-7d9c-x2x4z", "")}, "not_bound", false},
		{"a pod without a name", map[string]any{"k8s.pod": pod("", "0c8e3f3c")}, "not_bound", false},
		{"a pod that is text", map[string]any{"k8s.pod": "backups-7d9c-x2x4z"}, "claims", false},
		{"no jti", map[string]any{"jti": nil}, "not_bound", false},
		{"no namespace", map[string]any{"k8s.namespace": nil}, "claims", false},
		{"a namespace that is not the one of sub", map[string]any{"k8s.namespace": "kube-system"}, "claims", false},
		{"a ServiceAccount that is not the one of sub", map[string]any{"k8s.serviceaccount": pod("admin", "u")}, "claims", false},
		{"a sub of a person", map[string]any{"sub": "kubernetes-admin"}, "claims", false},
		{"a name that would change the path of the ID", map[string]any{
			"k8s.serviceaccount": pod("a/b", "u"), "sub": "system:serviceaccount:storage:a/b"}, "claims", false},
		{"no kubernetes.io claim", map[string]any{"kubernetes.io": nil}, "claims", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := v.Verify(context.Background(), c.sign(t, "k1", k8sClaims(tc.over)), k8sBoundary())
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			refusedReason(t, err, tc.reason)
			if (s != nil) != tc.named || tc.named && s.K8s.ID != backupsID {
				t.Errorf("subject = %+v", s)
			}
		})
	}
}

// A key that the entry does not hold is refused, and nothing is asked over the network for it.
//
// verifies: REQ-WORKLOAD-002
func TestAKeyThatTheEntryDoesNotHoldIsRefused(t *testing.T) {
	c, other := newCluster(t), newCluster(t)
	e := newEnv(t, envOptions{environment: "production", trust: c.trust()})
	b := k8sBoundary()
	b.Environment = "production"
	v := e.verifier()
	if _, err := v.Verify(context.Background(), c.sign(t, "k1", k8sClaims(nil)), b); err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{
		"a new key of the cluster":            other.sign(t, "k2", k8sClaims(nil)),
		"another key under the id of the one": other.sign(t, "k1", k8sClaims(nil)),
	} {
		t.Run(name, func(t *testing.T) {
			s, err := v.Verify(context.Background(), token, b)
			refusedReason(t, err, "signature")
			if s != nil {
				t.Errorf("a token that did not verify gave %+v", s)
			}
		})
	}
	if bad := e.svc.Check(context.Background()); len(bad) != 0 {
		t.Errorf("check = %v", bad)
	}
}

// The keys of a cluster may also come from its address, and then they are cached as those of any other issuer.
func TestAClusterWithAnAddressOfItsKeysIsFetchedOnce(t *testing.T) {
	i := newIDP(t)
	trust := &configv2alpha1.ExchangeTrust{Issuers: []*configv2alpha1.TrustedIssuer{{
		Issuer: i.srv.URL, Audiences: []string{testIssuer}, ProofKind: "k8s-sa-token", Cluster: "main", JwksUri: i.srv.URL + "/jwks",
	}}}
	e := newEnv(t, envOptions{trust: trust})
	v := e.verifier()
	over := k8sClaims(map[string]any{"iss": i.srv.URL})
	for _, claim := range []string{"repository", "ref", "ref_type", "event_name"} {
		over[claim] = nil
	}
	token := i.token(t, "k1", over)
	for range 2 {
		if s, err := v.Verify(context.Background(), token, k8sBoundary()); err != nil || s.K8s.ID != backupsID {
			t.Fatalf("subject = %+v, err = %v", s, err)
		}
	}
	if i.fetches() != 1 {
		t.Errorf("fetches = %d", i.fetches())
	}
}

// Every use of a token is in the audit log, with the same proof, whether it was refused for a claim or got to the decision.
//
// verifies: REQ-WORKLOAD-011
func TestTheRecordOfAnExchangeNamesTheWorkloadThePodAndTheProof(t *testing.T) {
	c := newCluster(t)
	e := newEnv(t, envOptions{trust: c.trust()})
	h := sha512.Sum384([]byte(clusterIssuer + "\x00pod-token-1"))
	proof := hex.EncodeToString(h[:])
	for _, tc := range []struct {
		name, reason string
		over         map[string]any
	}{
		// What a workload may have is not decided by any action yet, so a token that verifies ends here.
		{"first use", "proof_kind", nil},
		{"second use", "proof_kind", nil},
		{"a second audience", "token_audience", map[string]any{"aud": []string{testIssuer, "other"}}},
		{"after its end", "expired", map[string]any{"iat": t0.Add(-time.Hour).Unix(), "exp": t0.Unix()}},
		{"before its start", "claims", map[string]any{"nbf": t0.Add(time.Minute).Unix()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := c.sign(t, "k1", k8sClaims(tc.over))
			failure(t, e.exchange(request(token)), "invalid_request")
			r := e.lastRecord()
			for path, want := range map[string]any{
				"status_code":                          tc.reason,
				"unmapped.sluis.workload.id":           backupsID,
				"unmapped.sluis.workload.pod":          "backups-7d9c-x2x4z",
				"unmapped.sluis.workload.pod_uid":      "0c8e3f3c-7a55-4f0e-8f39-5f0a4c1a9b11",
				"unmapped.sluis.workload.proof_sha384": proof,
			} {
				if got := get(r, strings.Split(path, ".")...); got != want {
					t.Errorf("%s = %v, want %v", path, got, want)
				}
			}
			b, _ := json.Marshal(r)
			if strings.Contains(string(b), "pod-token-1") || strings.Contains(string(b), token) {
				t.Error("the record holds the jti or the token")
			}
		})
	}
	if n := len(e.policy.requests()) + len(e.signer.requests()) + len(e.dir.seen); n != 0 {
		t.Errorf("a workload reached policy, signer or the directory %d times", n)
	}
}

// A payload that says a thing twice is refused, also when the two names differ in case only: the entry was chosen by one of
// them, and the claims could be read from the other.
//
// verifies: REQ-WORKLOAD-010
func TestAPayloadThatSaysAThingTwiceIsRefused(t *testing.T) {
	c := newCluster(t)
	e := newEnv(t, envOptions{trust: c.trust()})
	v := e.verifier()
	plain, err := json.Marshal(k8sClaims(nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), c.signRaw(t, "k1", plain), k8sBoundary()); err != nil {
		t.Fatal(err)
	}
	for name, more := range map[string]string{
		"an issuer in two spellings":        `"iss":"https://evil.example.com","ISS":"` + clusterIssuer + `",`,
		"an audience twice":                 `"aud":["` + testIssuer + `","other"],`,
		"a letter that folds to an ASCII s": `"iſs":"` + clusterIssuer + `",`,
	} {
		t.Run(name, func(t *testing.T) {
			raw := "{" + more + string(plain[1:])
			if strings.Contains(more, "ISS") {
				raw = strings.Replace(raw, `"iss":"`+clusterIssuer+`",`, "", 1)
			}
			s, err := v.Verify(context.Background(), c.signRaw(t, "k1", []byte(raw)), k8sBoundary())
			refusedReason(t, err, "claims")
			if s != nil {
				t.Errorf("subject = %+v", s)
			}
		})
	}
}

// Anybody can send a token with an unknown key id, so the warning about it is written once for a time, and says how many
// tokens it left out.
func TestTheWarningAboutAnUnknownKeyIsWrittenOnceForATime(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	c, other := newCluster(t), newCluster(t)
	e := newEnv(t, envOptions{trust: c.trust()})
	now := t0
	v := e.verifierAt(func() time.Time { return now })
	try := func(kid string) {
		_, err := v.Verify(context.Background(), other.sign(t, kid, k8sClaims(nil)), k8sBoundary())
		refusedReason(t, err, "signature")
	}
	try("k1") // a known id with a wrong signature is no new key
	if n := strings.Count(log.String(), "does not hold"); n != 0 {
		t.Fatalf("%d warnings", n)
	}
	for range 5 {
		try("k2")
	}
	now = now.Add(time.Minute)
	try(strings.Repeat("k", 200))
	if n := strings.Count(log.String(), "does not hold"); n != 2 {
		t.Errorf("%d warnings, want 2: %s", n, log.String())
	}
	if !strings.Contains(log.String(), "kid=k2 not_logged=0") || !strings.Contains(log.String(), "not_logged=4") || strings.Contains(log.String(), "kkkk") {
		t.Errorf("log: %s", log.String())
	}
}
