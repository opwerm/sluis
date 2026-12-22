//go:build sluis_test

package keyd

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/protobuf/proto"

	keyv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/key/v2alpha1"
)

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func publicKey(t *testing.T, n *node, actor, purpose string) (*ecdsa.PublicKey, string) {
	t.Helper()
	res, err := n.client(actor).PublicKey(context.Background(), connect.NewRequest(&keyv2alpha1.PublicKeyRequest{Purpose: purpose}))
	if err != nil {
		t.Fatalf("PublicKey(%s): %v", purpose, err)
	}
	k, err := x509.ParsePKIXPublicKey(res.Msg.GetSpkiDer())
	if err != nil {
		t.Fatal(err)
	}
	return k.(*ecdsa.PublicKey), res.Msg.GetKeyId()
}

func signReq(purpose string, content []byte) *connect.Request[keyv2alpha1.SignRequest] {
	alg := "ES384"
	if purpose == "audit-log" {
		alg = "ES256" // the one exception to P-384 (D-25)
	}
	if purpose == "token-signing-rs256" {
		alg = "RS256" // the per-audience exception
	}
	return connect.NewRequest(&keyv2alpha1.SignRequest{Purpose: purpose, Content: content, Algorithm: alg})
}

func tokenInput(kid string, header, payload string) []byte {
	if header == "" {
		header = fmt.Sprintf(`{"alg":"ES384","kid":%q,"typ":"at+jwt"}`, kid)
	}
	if payload == "" {
		payload = `{"iss":"https://idp.example.com","aud":"app","iat":1000,"exp":1300,"sub":"alice"}`
	}
	return []byte(b64(header) + "." + b64(payload))
}

func TestSignTokenVerifiesWithJose(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	pub, kid := publicKey(t, n, "signer", "token-signing")
	in := tokenInput(kid, "", "")
	res, err := n.client("signer").Sign(context.Background(), signReq("token-signing", in))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Msg.GetSignatureRaw()) != 96 || res.Msg.GetKeyId() != kid {
		t.Fatalf("raw signature %d bytes, key id %q", len(res.Msg.GetSignatureRaw()), res.Msg.GetKeyId())
	}
	token := string(in) + "." + base64.RawURLEncoding.EncodeToString(res.Msg.GetSignatureRaw())
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES384})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := jws.Verify(jose.JSONWebKey{Key: pub, KeyID: kid, Algorithm: "ES384", Use: "sig"})
	if err != nil || !strings.Contains(string(payload), `"aud":"app"`) {
		t.Fatalf("go-jose Verify = %q, %v", payload, err)
	}
	// The DER form verifies over the SHA-384 digest.
	digest := sha512.Sum384(in)
	if !ecdsa.VerifyASN1(pub, digest[:], res.Msg.GetSignatureDer()) {
		t.Fatal("the DER signature does not verify")
	}
	// The key id is the RFC 7638 thumbprint go-jose computes.
	tp, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil || base64.RawURLEncoding.EncodeToString(tp) != kid {
		t.Fatalf("thumbprint = %q, key id %q (%v)", base64.RawURLEncoding.EncodeToString(tp), kid, err)
	}
	// A token signature is an audit fact; the signature itself is not in it.
	if n.audit.count(ActionSign) != 1 {
		t.Fatalf("key.sign events = %d, want 1", n.audit.count(ActionSign))
	}
}

// verifies: REQ-ISO-008, REQ-KEYS-029
func TestSignRefusals(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	_, kid := publicKey(t, n, "signer", "token-signing")
	good := tokenInput(kid, "", "")
	cases := map[string][]byte{
		"no aud":        tokenInput(kid, "", `{"iss":"i","iat":1,"exp":2}`),
		"alg ES256":     tokenInput(kid, fmt.Sprintf(`{"alg":"ES256","kid":%q,"typ":"JWT"}`, kid), ""),
		"wrong kid":     tokenInput("other", "", ""),
		"not a JWS":     []byte("just some bytes"),
		"empty":         nil,
		"exp not > iat": tokenInput(kid, "", `{"iss":"i","aud":"a","iat":5,"exp":5}`),
	}
	for name, c := range cases {
		_, err := n.client("signer").Sign(context.Background(), signReq("token-signing", c))
		wantRefusalNamed(t, name, err, connect.CodeInvalidArgument, "content")
	}
	if n.driver.signs.Load() != 0 {
		t.Fatal("the driver was asked to sign refused content")
	}
	_, err := n.client("signer").Sign(context.Background(), connect.NewRequest(&keyv2alpha1.SignRequest{Purpose: "token-signing", Content: good, Algorithm: "ES256"}))
	wantRefusal(t, err, connect.CodeInvalidArgument, "algorithm")
	// Another actor, another purpose.
	_, err = n.client("session").Sign(context.Background(), signReq("token-signing", good))
	wantRefusal(t, err, connect.CodePermissionDenied, "rule")
	_, err = n.client("signer").Sign(context.Background(), signReq("audit-log", []byte("x\n1\n"+base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n")))
	wantRefusal(t, err, connect.CodePermissionDenied, "rule")
	// A purpose the KeyPlan does not enable has no key, even for an actor whose rule names it.
	_, err = n.client("signer").Sign(context.Background(), signReq("release-signing", good))
	wantRefusal(t, err, connect.CodeInvalidArgument, "purpose")
	// Every refusal is an audit fact.
	if n.audit.count(ActionRefuse) < 8 {
		t.Fatalf("key.refuse events = %d", n.audit.count(ActionRefuse))
	}
}

// verifies: REQ-KEYS-081
func TestSignCheckpointIsNotAudited(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	pub, kid := publicKey(t, n, "writer", "audit-log")
	root := base64.StdEncoding.EncodeToString(make([]byte, 32))
	body := []byte("example.com/log\n7\n" + root + "\n")
	res, err := n.client("writer").Sign(context.Background(), signReq("audit-log", body))
	if err != nil {
		t.Fatal(err)
	}
	// D-25: the audit-log key is P-256 and signs the SHA-256 of the note body, as C2SP signature type 0x02 does.
	if pub.Curve != elliptic.P256() {
		t.Fatal("the audit-log key is not a P-256 key")
	}
	digest := sha256.Sum256(body)
	if !ecdsa.VerifyASN1(pub, digest[:], res.Msg.GetSignatureDer()) || res.Msg.GetKeyId() != kid {
		t.Fatal("the checkpoint signature does not verify over SHA-256")
	}
	if len(res.Msg.GetSignatureRaw()) != 64 {
		t.Fatalf("raw signature of %d octets, want 64 for P-256", len(res.Msg.GetSignatureRaw()))
	}
	// The SHA-384 form of every other purpose is not accepted for it.
	_, err = n.client("writer").Sign(context.Background(), connect.NewRequest(&keyv2alpha1.SignRequest{Purpose: "audit-log", Content: body, Algorithm: "ES384"}))
	wantRefusal(t, err, connect.CodeInvalidArgument, "algorithm")
	for _, bad := range []string{"example.com/log\n7\n" + root, "example.com/log\n07\n" + root + "\n", "x\n7\nAAAA\n", "hello"} {
		_, err := n.client("writer").Sign(context.Background(), signReq("audit-log", []byte(bad)))
		wantRefusal(t, err, connect.CodeInvalidArgument, "content")
	}
	// A JWS input is not a checkpoint, and a checkpoint is not a JWS input.
	_, err = n.client("writer").Sign(context.Background(), signReq("audit-log", tokenInput(kid, "", "")))
	wantRefusal(t, err, connect.CodeInvalidArgument, "content")
	// D-24: an audit-log signature makes no audit record.
	if c := n.audit.count(ActionSign); c != 0 {
		t.Fatalf("key.sign events after an audit-log signature = %d, want 0", c)
	}
}

func TestSignRateLimit(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	_, kid := publicKey(t, n, "signer", "token-signing")
	in := tokenInput(kid, "", "")
	c := n.client("signer")
	for i := range 100 {
		if _, err := c.Sign(context.Background(), signReq("token-signing", in)); err != nil {
			t.Fatalf("signature %d inside the burst: %v", i, err)
		}
	}
	_, err := c.Sign(context.Background(), signReq("token-signing", in))
	wantRefusal(t, err, connect.CodeResourceExhausted, "rate")
	e.clock.advance(100 * time.Millisecond) // 5 tokens
	for i := range 5 {
		if _, err := c.Sign(context.Background(), signReq("token-signing", in)); err != nil {
			t.Fatalf("signature %d after the refill: %v", i, err)
		}
	}
	if _, err := c.Sign(context.Background(), signReq("token-signing", in)); err == nil {
		t.Fatal("the bucket gave more than it refilled")
	}
}

func TestSignCatchesABadDriverSignature(t *testing.T) {
	e := newTestEnv(t, "development")
	d := newFakeDriver("software")
	d.badSignature = true
	n := e.startedNode(nodeOpts{driver: d})
	_, kid := publicKey(t, n, "signer", "token-signing")
	_, err := n.client("signer").Sign(context.Background(), signReq("token-signing", tokenInput(kid, "", "")))
	if connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("code = %v (%v), want internal", connect.CodeOf(err), err)
	}
}

func TestPublicKey(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	_, kid := publicKey(t, n, "signer", "token-signing")
	if kid == "" {
		t.Fatal("empty key id")
	}
	// writer may not read the token key, and nobody may read the wrapping key.
	_, err := n.client("writer").PublicKey(context.Background(), connect.NewRequest(&keyv2alpha1.PublicKeyRequest{Purpose: "token-signing"}))
	wantRefusal(t, err, connect.CodePermissionDenied, "rule")
	_, err = n.client("signer").PublicKey(context.Background(), connect.NewRequest(&keyv2alpha1.PublicKeyRequest{Purpose: "wrapping"}))
	wantRefusal(t, err, connect.CodePermissionDenied, "rule")
}

// verifies: REQ-KEYS-029, REQ-KEYS-042
func TestMac(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	mac := func(actor, purpose, tenant, label, input, epoch string) ([]byte, error) {
		res, err := n.client(actor).Mac(context.Background(), connect.NewRequest(&keyv2alpha1.MacRequest{
			Purpose: purpose, Tenant: tenant, Label: label, Input: []byte(input), Epoch: epoch,
		}))
		if err != nil {
			return nil, err
		}
		return res.Msg.GetMac(), nil
	}
	a, err := mac("session", "mac", "", "link-id", "alice", "")
	if err != nil || len(a) != 48 {
		t.Fatalf("Mac = %x, %v", a, err)
	}
	again, _ := mac("session", "mac", "", "link-id", "alice", "")
	other, _ := mac("session", "mac", "", "upstream-session", "alice", "")
	input, _ := mac("session", "mac", "", "link-id", "bob", "")
	if string(a) != string(again) {
		t.Error("the same input and label gave two values")
	}
	if string(a) == string(other) {
		t.Error("two labels gave one value")
	}
	if string(a) == string(input) {
		t.Error("two inputs gave one value")
	}
	// The label is bound by its length: label "ab" + input "c" is not label "a" + input "bc".
	x, _ := mac("session", "mac", "", "ab", "c", "")
	y, _ := mac("session", "mac", "", "a", "bc", "")
	if string(x) == string(y) {
		t.Error("the label and the input run together")
	}
	// Pseudonyms: per tenant and epoch.
	p1, err := mac("reader", "pseudonym", "acme", "audit-subject", "alice", "202611")
	if err != nil {
		t.Fatal(err)
	}
	p2, _ := mac("reader", "pseudonym", "acme", "audit-subject", "alice", "202612")
	p3, _ := mac("reader", "pseudonym", "globex", "audit-subject", "alice", "202611")
	if string(p1) == string(p2) || string(p1) == string(p3) {
		t.Error("a pseudonym did not change with the epoch or the tenant")
	}
	// Refusals.
	for name, c := range map[string]struct {
		actor, purpose, tenant, label, epoch string
		code                                 connect.Code
		reason                               string
	}{
		"empty label":         {"session", "mac", "", "", "", connect.CodeInvalidArgument, "label"},
		"mac with a tenant":   {"session", "mac", "acme", "l", "", connect.CodeInvalidArgument, "tenant"},
		"pseudonym no tenant": {"reader", "pseudonym", "", "l", "202611", connect.CodeInvalidArgument, "tenant"},
		"no epoch":            {"reader", "pseudonym", "acme", "l", "", connect.CodeInvalidArgument, "epoch"},
		"bad epoch":           {"reader", "pseudonym", "acme", "l", "202613", connect.CodeInvalidArgument, "epoch"},
		"epoch on mac":        {"session", "mac", "", "l", "202611", connect.CodeInvalidArgument, "epoch"},
		"pairwise (retired)":  {"session", "pairwise", "acme", "l", "", connect.CodeInvalidArgument, "purpose"},
		"data is not a mac":   {"session", "data", "acme", "l", "", connect.CodeInvalidArgument, "purpose"},
		"no rule":             {"reader", "mac", "", "l", "", connect.CodePermissionDenied, "rule"},
	} {
		_, err := mac(c.actor, c.purpose, c.tenant, c.label, "x", c.epoch)
		wantRefusalNamed(t, name, err, c.code, c.reason)
	}
}

// The mac key never leaves key@: the only operation on the boundary's mac key is Mac, which returns a keyed hash. Seal,
// Open, Sign and PublicKey on that purpose are refused, even for session, the actor that holds the Mac rule, and nothing
// was signed.
func TestMacKeyIsNeverExtracted(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	ctx := context.Background()
	c := n.client("session")
	// The control: Mac works, so the refusals below are about the other operations.
	if _, err := c.Mac(ctx, connect.NewRequest(&keyv2alpha1.MacRequest{Purpose: "mac", Label: "l", Input: []byte("x")})); err != nil {
		t.Fatalf("Mac under mac: %v", err)
	}
	refused := func(op string, err error) {
		t.Helper()
		if code := connect.CodeOf(err); err == nil || (code != connect.CodePermissionDenied && code != connect.CodeInvalidArgument) {
			t.Errorf("%s: err = %v, want a refusal", op, err)
		}
	}
	for _, purpose := range []string{"mac"} {
		tenant := ""
		_, err := seal1(c, purpose, "person", tenant, vecID, []byte("x"), nil)
		refused("Seal "+purpose, err)
		_, err = open1(c, purpose, "person", tenant, vecID, []byte("not-an-envelope"), nil)
		refused("Open "+purpose, err)
		_, err = c.Sign(ctx, signReq(purpose, []byte("x")))
		refused("Sign "+purpose, err)
		_, err = c.PublicKey(ctx, connect.NewRequest(&keyv2alpha1.PublicKeyRequest{Purpose: purpose}))
		refused("PublicKey "+purpose, err)
	}
	if n.driver.signs.Load() != 0 {
		t.Fatal("the driver was asked to sign")
	}
}

// The mac key of the boundary exists at generation 1 only: no call makes another generation of it (an epoch on it is
// refused; only the pseudonym key is rolled by epoch), so the keys the store holds for it are one wrap of generation 1
// per recipient. A rotation job, when it is built, must skip this purpose (ADR 0006); this test is the tripwire that
// fails when a second generation appears.
//
// verifies: REQ-KEYS-043
func TestMacKeyIsNeverMadeInAnotherGeneration(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	ctx := context.Background()
	mac := func(purpose, tenant, epoch string) error {
		_, err := n.client("session").Mac(ctx, connect.NewRequest(&keyv2alpha1.MacRequest{Purpose: purpose, Tenant: tenant, Label: "l", Input: []byte("x"), Epoch: epoch}))
		return err
	}
	for _, c := range []struct{ purpose, tenant string }{{"mac", ""}} {
		if err := mac(c.purpose, c.tenant, ""); err != nil {
			t.Fatalf("Mac under %s: %v", c.purpose, err)
		}
		// A second generation cannot be asked for: an epoch is refused on both purposes.
		wantRefusal(t, mac(c.purpose, c.tenant, "202611"), connect.CodeInvalidArgument, "epoch")
	}
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	seen := map[string]int{}
	for _, it := range e.store.items {
		if it.GetAddress().GetKind() != "data-key-wrap" {
			continue
		}
		w := &keyv2alpha1.DataKeyWrap{}
		if err := proto.Unmarshal(it.GetValue(), w); err != nil {
			t.Fatal(err)
		}
		if w.GetPurpose() != "mac" {
			continue
		}
		seen[w.GetPurpose()]++
		if w.GetGeneration() != 1 || !strings.Contains(it.GetAddress().GetId(), "/1/") {
			t.Errorf("a wrap of %s at generation %d (%s)", w.GetPurpose(), w.GetGeneration(), it.GetAddress().GetId())
		}
	}
	if seen["mac"] == 0 {
		t.Fatalf("the test saw wraps %v, want the mac purpose", seen)
	}
}

// The pairwise purpose is retired (decision SB1 A, ADR 0006): no actor may Mac, Seal, Open or Sign under it, for a tenant
// or for the boundary, with or without a grant, and no call makes a wrap for it. A person's sub is made of no key.
//
// verifies: REQ-SUBJ-073
func TestThePairwisePurposeIsRetired(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	ctx := context.Background()
	for _, actor := range []string{"session", "exchange", "reader"} {
		grant := n.grant(actor, []string{"acme"}, []string{"seal", "open", "mac"}, time.Minute) // before the client: making a grant speaks as policy
		c := n.client(actor)
		for _, tenant := range []string{"acme", ""} {
			_, err := c.Mac(ctx, connect.NewRequest(&keyv2alpha1.MacRequest{Purpose: "pairwise", Tenant: tenant, Label: "l", Input: []byte("x")}))
			wantRefusal(t, err, connect.CodeInvalidArgument, "purpose")
			if _, err := seal1(c, "pairwise", "person", tenant, vecID, []byte("x"), grant); err == nil {
				t.Errorf("%s: Seal under pairwise for %q was answered", actor, tenant)
			}
			if _, err := open1(c, "pairwise", "person", tenant, vecID, []byte("not-an-envelope"), grant); err == nil {
				t.Errorf("%s: Open under pairwise for %q was answered", actor, tenant)
			}
			if _, err := c.Sign(ctx, signReq("pairwise", []byte("x"))); err == nil {
				t.Errorf("%s: Sign under pairwise was answered", actor)
			}
		}
	}
	if got := wrapPurposes(t, e); len(got["acme"]) != 0 || slices.Contains(got[""], "pairwise") {
		t.Errorf("a wrap was made for the retired purpose: %v", got)
	}
}
