package exchanged

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
	signerv2alpha1 "sluis.id/gen/go/sluis/signer/v2alpha1"
	"sluis.id/gen/go/sluis/signer/v2alpha1/signerv2alpha1connect"
	"sluis.id/kits/go/store"
)

// KindOwn is the Kind of a Subject that this boundary's own issuer signed.
const KindOwn = "own"

// KindGitHubOIDC is the proof kind of a GitHub Actions identity token (ADR 0022). It is also the value of the Cedar
// attribute Workload.verifier, and the built-in forbid of policy names it by this string
// (actors/policy/src/schema.rs): a test in actors/policy pins the two to each other.
// TODO(#961): the workload exchange sets Workload.verifier from this constant. REQ-WORKLOAD-007 stays partial until an
// end-to-end test (a verified token, the entity attributes, a refusal of artifact.sign) runs in CI (#890).
const KindGitHubOIDC = "github-oidc"

// KindK8sSA is the proof kind of a projected Kubernetes ServiceAccount token (ADR 0022, ADR 0109). The loader of store@
// holds an entry of this kind to its own rules by this string (actors/store/src/config/rules.rs).
const KindK8sSA = "k8s-sa-token"

const (
	// maxToken bounds a subject token. An access token of the first version is under 2 KiB.
	maxToken = 16 << 10

	// skew is the leeway for the clocks of the two sides, on iat and nbf. exp has none: a token that has expired is
	// over.
	skew = 30 * time.Second

	// refetchGap is how soon a key set is fetched again for a key id it does not hold. A rotation shows within the
	// gap, and an unknown kid cannot be used to flood the signer or an issuer.
	refetchGap = 30 * time.Second

	// ownSetTTL is how long the key set of the boundary's own issuer is kept in memory.
	ownSetTTL = time.Minute

	// maxKeys bounds a key set of an issuer.
	maxKeys = 32

	// minRSABits is the smallest RSA key a trusted issuer may sign with.
	minRSABits = 2048

	// replayCap is the longest a proof may stay valid and still be guarded: the maximum of the kind ReplayGuard.
	replayCap = time.Hour
)

// Subject is a verified subject token: the claims exchange reads, never the token itself.
type Subject struct {
	// Kind is KindOwn, or the proof kind of the trusted issuer that signed the token (ADR 0022).
	Kind     string
	Issuer   string
	Subject  string // sub
	Audience string // aud, the one client id
	ClientID string // client_id, the client the token was issued to
	// Client is the declaration of ClientID, read when the token was verified; nil for the token of a trusted issuer.
	Client *configv2alpha1.InstallationClient
	JTI    string
	SID    string // sid, the session chain that backs the token
	// agent is the verified payload of a token of an agent session, nil for every other token. Only the path of
	// agent.go reads it.
	agent []byte

	ACR         *string
	AMR         []string
	AMRPresent  bool
	AuthTime    *int64
	Issued, Exp time.Time

	// Workload holds the verified claims of a GitHub Actions job, set only when Kind is KindGitHubOIDC.
	Workload *Workload

	// K8s holds the verified claims of a Kubernetes ServiceAccount token, set only when Kind is KindK8sSA.
	K8s *K8sWorkload
}

// Verifier checks subject tokens (RFC 8693 section 2.1, subject_token; ADR 0022, "Proofs and the exchange"). It holds
// public material only: the key set of the boundary's own issuer, from signer, and the key sets of the issuers that
// ExchangeTrust names.
type Verifier struct {
	cfg    *Config
	signer signerv2alpha1connect.SignerServiceClient
	now    func() time.Time
	dev    *http.Client
	strict *http.Client

	mu        sync.Mutex
	own       *jose.JSONWebKeySet
	ownAt     time.Time
	ownTried  time.Time
	triedKeys map[string]time.Time  // issuer -> the last fetch for an unknown kid
	unknown   map[string]unknownKid // issuer -> the warnings about a kid that its entry does not hold
}

// NewVerifier returns the verifier. now is the clock; nil means time.Now.
func NewVerifier(cfg *Config, signer signerv2alpha1connect.SignerServiceClient, now func() time.Time) *Verifier {
	if now == nil {
		now = time.Now
	}
	return &Verifier{
		cfg: cfg, signer: signer, now: now,
		dev: newHTTPClient(true), strict: newHTTPClient(false),
		triedKeys: map[string]time.Time{}, unknown: map[string]unknownKid{},
	}
}

func (v *Verifier) client(dev bool) *http.Client {
	if dev {
		return v.dev
	}
	return v.strict
}

// Verify checks a subject token: its signature against the keys of its issuer, then its claims. The issuer is the
// boundary's own, or one that ExchangeTrust names; any other is refused (REQ-EXCH-006). It returns an answer in the
// form of the token endpoint for a token that is not acceptable, and an outage for a dependency that did not answer.
//
// With a refusal it returns a Subject only when the token of a Kubernetes workload verified and one of its claims was
// refused: the record of the refusal names the workload (ADR 0109).
func (v *Verifier) Verify(ctx context.Context, raw string, b *configv2alpha1.Boundary) (*Subject, error) {
	if raw == "" || len(raw) > maxToken {
		return nil, invalidRequest(reasonSubjectToken)
	}
	tok, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES384, jose.ES256, jose.RS256})
	if err != nil || len(tok.Signatures) != 1 {
		// Not a compact JWS, or an algorithm outside the list: none, HS256 and the rest never get as far as a key.
		return nil, invalidRequest(reasonSignature)
	}
	// The issuer picks the keys, and only the keys. Nothing else of the unverified payload is read before the
	// signature has verified.
	var peek struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(tok.UnsafePayloadWithoutVerification(), &peek) != nil || peek.Iss == "" {
		return nil, invalidRequest(reasonClaims)
	}
	if peek.Iss == b.GetIssuer() {
		return v.verifyOwn(ctx, tok)
	}
	trust, err := v.cfg.Trust(ctx)
	if err != nil {
		return nil, unavailable("store", err)
	}
	for _, ti := range trust.GetIssuers() {
		if ti.GetIssuer() == peek.Iss {
			return v.verifyTrusted(ctx, tok, ti, b)
		}
	}
	return nil, invalidRequest(reasonIssuer)
}

// verifyOwn checks a token that the boundary's own issuer signed: ES384, typ at+jwt (RFC 9068 section 4), and a
// client that the boundary registered.
func (v *Verifier) verifyOwn(ctx context.Context, tok *jose.JSONWebSignature) (*Subject, error) {
	sig := tok.Signatures[0]
	if sig.Header.Algorithm != string(jose.ES384) {
		return nil, invalidRequest(reasonSignature)
	}
	// RFC 9068 section 4: a resource server checks typ, so that an ID token cannot be taken for an access token.
	if typ, _ := sig.Protected.ExtraHeaders[jose.HeaderType].(string); typ != "at+jwt" {
		return nil, invalidRequest(reasonSignature)
	}
	payload, err := v.verifyWith(tok, sig.Header.KeyID, func(refresh bool) (*jose.JSONWebKeySet, error) { return v.ownKeys(ctx, refresh) })
	if err != nil {
		return nil, err
	}
	s, err := v.claims(payload, v.now())
	if err != nil {
		return nil, err
	}
	s.Kind = KindOwn
	// A token of an agent session is a subject for the server in front of it and for no other caller (ADR 0097, "The
	// second server"). What kind it is comes from the verified payload, and nothing else of it is checked here: run
	// refuses it unless the caller is a front, and agent.go then holds it to the whole shape.
	if agentToken(payload) {
		s.agent = payload
		return s, nil
	}
	if s.JTI == "" || s.ClientID == "" || s.Audience == "" || s.Audience != s.ClientID {
		// A token that the boundary issued to a client carries that client as aud and client_id (ADR 0020). One that
		// names another audience is a token for a relying party or the product of an exchange, and an exchange only
		// narrows (REQ-EXCH-004). This check does NOT stop an exchange for itself by a confidential client, whose
		// token has aud == client_id like a sign-in token and no marker that session does not set; mayBeExchanged
		// refuses it by the client's kind (REQ-EXCH-020, TestREQ_EXCH_020_AConfidentialClientsExchangedToken...).
		// A native public client's exchange for itself is a valid subject by design: it re-issues what the client
		// holds, bounded by the subject's exp, with policy, the directory and the narrowed groups checked again.
		return nil, invalidRequest(reasonClaims)
	}
	c, err := v.cfg.Client(ctx, s.ClientID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, invalidRequest(reasonClient)
		}
		return nil, unavailable("store", err)
	}
	// The token of an agent client is no subject, however native and public the client is: it was issued while the client
	// was a person's, or by nothing this build does.
	if !humanSessions(c) {
		return nil, invalidRequest(reasonSessionClass)
	}
	if !mayBeExchanged(c) {
		return nil, invalidRequest(reasonClientKind)
	}
	s.Client = c
	return s, nil
}

// agentToken says whether a verified payload has a claim of an agent session, `act` or `scope` (ADR 0097), whatever the
// claim holds. A payload that is not an object was refused with the claims before this is asked.
func agentToken(payload []byte) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return true
	}
	_, act := m["act"]
	_, scope := m["scope"]
	return act || scope
}

// mayBeExchanged says whether a token issued to the client may be the subject of an exchange (REQ-EXCH-020). Until
// `private_key_jwt` lands, exchange cannot check every way a client may authenticate, so a relying party's own
// sign-in token must not let that relying party, or another, mint a token for any audience. Only the token of the
// native public client that a person runs on their own machine (0021: kind `public`, profile `native`, as the
// installation's CLI) is a subject. A public client with no profile, a confidential client, a machine client and a
// browser client are not.
//
// This rule is also what keeps a token that exchange issued to a confidential client from being exchanged again:
// exchange issues client_id = the requester, and that token has aud == client_id like a sign-in token. Nothing else
// in the token tells the two apart (signer's claim set is fixed, ADR 0020), so lifting this rule, which lasts until
// `private_key_jwt` lands, needs a marker that only exchange sets and a refusal on it here first. Only tokens issued
// to confidential clients are kept out: a native public client's token for itself stays a subject by design.
func mayBeExchanged(c *configv2alpha1.InstallationClient) bool {
	return c.GetKind() == "public" && c.GetProfile() == "native"
}

// verifyTrusted checks a token of an issuer that ExchangeTrust names: the keys are the issuer's published ones or those
// that the entry holds, the audience is one the entry accepts, and a proof with a jti is accepted once (ADR 0022:
// ReplayGuard). The token of a Kubernetes workload may be shown again while it is valid, and is held to more for it
// (ADR 0109, k8s.go).
func (v *Verifier) verifyTrusted(ctx context.Context, tok *jose.JSONWebSignature, ti *configv2alpha1.TrustedIssuer, b *configv2alpha1.Boundary) (*Subject, error) {
	// A proof kind of "own" would make a trusted issuer's token pass for a token of this boundary.
	if ti.GetProofKind() == "" || ti.GetProofKind() == KindOwn || (ti.GetJwksUri() == "" && len(ti.GetKeys()) == 0) || len(ti.GetAudiences()) == 0 {
		return nil, invalidRequest(reasonIssuer)
	}
	sig := tok.Signatures[0]
	payload, err := v.verifyWith(tok, sig.Header.KeyID, func(refresh bool) (*jose.JSONWebKeySet, error) {
		return v.trustedKeys(ctx, ti, development(b), refresh)
	})
	if err != nil {
		v.unknownKey(ti, sig.Header.KeyID)
		return nil, err
	}
	now := v.now()
	// The entry was chosen by the unverified payload, which Go reads with any case of a name. A payload that names one
	// claim twice, or in two spellings, says two things, and is refused before anything is read from it.
	if !plainClaims(payload) {
		return nil, invalidRequest(reasonClaims)
	}
	if ti.GetProofKind() == KindK8sSA {
		return v.verifyK8s(payload, ti, b, now)
	}
	s, err := v.claims(payload, now)
	if err != nil {
		return nil, err
	}
	if s.Issuer != ti.GetIssuer() {
		return nil, invalidRequest(reasonClaims)
	}
	s.Kind = ti.GetProofKind()
	if s.Kind == KindGitHubOIDC {
		// The claims of the job are read from the verified payload and nowhere else.
		w, ok := githubWorkload(payload)
		if !ok {
			return nil, invalidRequest(reasonClaims)
		}
		s.Workload = w
	}
	if !contains(ti.GetAudiences(), s.Audience) && !audienceIn(payload, ti.GetAudiences()) {
		return nil, invalidRequest(reasonClaims)
	}
	if s.JTI != "" {
		if err := v.guard(ctx, s, now); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// audienceIn says whether an aud that is an array holds one of the accepted audiences (RFC 7519 section 4.1.3).
func audienceIn(payload []byte, accepted []string) bool {
	var m struct {
		Aud []string `json:"aud"`
	}
	if json.Unmarshal(payload, &m) != nil {
		return false
	}
	for _, a := range m.Aud {
		if contains(accepted, a) {
			return true
		}
	}
	return false
}

// guard marks the proof as presented, and refuses a proof that was (ADR 0022: a proof that carries a jti is checked
// against ReplayGuard). The id is the hash of the issuer and the jti, so the store shows neither. The mark lives as
// long as the proof is valid; a proof that is valid for longer than the kind allows cannot be guarded and is refused.
func (v *Verifier) guard(ctx context.Context, s *Subject, now time.Time) error {
	left := s.Exp.Sub(now)
	if left <= 0 {
		return invalidRequest(reasonExpired)
	}
	if left > replayCap {
		return invalidRequest(reasonReplay)
	}
	h := sha512.New384()
	h.Write([]byte(s.Issuer))
	h.Write([]byte{0})
	h.Write([]byte(s.JTI))
	id := "exchange/" + hex.EncodeToString(h.Sum(nil))
	_, err := v.cfg.replay.Create(ctx, "", id, &exchangev2alpha1.ReplayGuard{SeenAt: timestamppb.New(now)}, store.WithTTL(left))
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrExists):
		return invalidRequest(reasonReplay)
	}
	return unavailable("store", err)
}

// verifyWith verifies the token with the key of kid, from the set that keys returns. A key id the set does not
// hold, or a signature that does not verify, makes one fresh fetch (a key rotation), which the callers limit.
func (v *Verifier) verifyWith(tok *jose.JSONWebSignature, kid string, keys func(refresh bool) (*jose.JSONWebKeySet, error)) ([]byte, error) {
	for _, refresh := range []bool{false, true} {
		set, err := keys(refresh)
		if err != nil {
			return nil, err
		}
		candidates := set.Keys
		if kid != "" {
			candidates = set.Key(kid)
		}
		for _, k := range candidates {
			if k.Use != "" && k.Use != "sig" {
				continue
			}
			if rk, ok := k.Key.(*rsa.PublicKey); ok && rk.N.BitLen() < minRSABits {
				continue
			}
			if b, err := tok.Verify(k); err == nil {
				return b, nil
			}
		}
	}
	return nil, invalidRequest(reasonSignature)
}

// ownKeys returns the key set of the boundary's own issuer, from signer (ADR 0017: the key set is the kind
// SigningRing, which signer writes; exchange is not a reader of the kind, so it asks signer for it).
func (v *Verifier) ownKeys(ctx context.Context, refresh bool) (*jose.JSONWebKeySet, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	if v.own != nil && now.Sub(v.ownAt) < ownSetTTL && (!refresh || now.Sub(v.ownTried) < refetchGap) {
		return v.own, nil
	}
	if refresh {
		v.ownTried = now
	}
	res, err := v.signer.KeySet(ctx, connect.NewRequest(&signerv2alpha1.KeySetRequest{}))
	if err != nil {
		if v.own != nil {
			// A key set that was good a minute ago still checks a signature; a stale set is never used past
			// ownSetTTL, so the signer being down for longer than that fails closed.
			if now.Sub(v.ownAt) < ownSetTTL {
				return v.own, nil
			}
		}
		return nil, unavailable("signer", err)
	}
	set, err := parseSet(res.Msg.GetJwksJson())
	if err != nil {
		return nil, unavailable("signer", err)
	}
	v.own, v.ownAt = set, now
	return set, nil
}

// parseSet reads a JWK Set (RFC 7517 section 5): public keys only, at most maxKeys.
func parseSet(b []byte) (*jose.JSONWebKeySet, error) {
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, errors.New("not a JWK Set")
	}
	if len(set.Keys) == 0 || len(set.Keys) > maxKeys {
		return nil, errors.New("no key, or too many")
	}
	out := set.Keys[:0]
	for _, k := range set.Keys {
		if k.Valid() && k.IsPublic() {
			out = append(out, k)
		}
	}
	set.Keys = out
	if len(set.Keys) == 0 {
		return nil, errors.New("no usable key")
	}
	return &set, nil
}

// trustedKeys returns the key set of a trusted issuer: from VerifierKeyCache while it is fresh, otherwise fetched
// from the issuer's jwks_uri and kept for as long as HTTP caching allows, 24 hours at most (ADR 0022). A refresh
// fetches again, at most once in refetchGap for the issuer.
//
// An entry that holds the keys itself needs no network and no cache: nothing is fetched, for an unknown key id either
// (ADR 0109).
func (v *Verifier) trustedKeys(ctx context.Context, ti *configv2alpha1.TrustedIssuer, dev, refresh bool) (*jose.JSONWebKeySet, error) {
	if len(ti.GetKeys()) > 0 {
		set, err := declaredKeys(ti.GetKeys())
		if err != nil {
			return nil, unavailable("config", err)
		}
		return set, nil
	}
	sum := sha256.Sum256([]byte(ti.GetIssuer()))
	id := hex.EncodeToString(sum[:])
	now := v.now()
	var cached *jose.JSONWebKeySet
	it, err := v.cfg.keys.Get(ctx, "", id)
	switch {
	case err == nil:
		if cached, err = parseSet(it.Value.GetJwksJson()); err != nil {
			cached = nil
		}
	case !errors.Is(err, store.ErrNotFound):
		return nil, unavailable("store", err)
	}
	if cached != nil && !refresh {
		return cached, nil
	}
	v.mu.Lock()
	if refresh && cached != nil && now.Sub(v.triedKeys[ti.GetIssuer()]) < refetchGap {
		v.mu.Unlock()
		return cached, nil
	}
	v.triedKeys[ti.GetIssuer()] = now
	v.mu.Unlock()

	f, err := get(ctx, v.client(dev), ti.GetJwksUri(), dev)
	if err != nil {
		if cached != nil {
			return cached, nil
		}
		return nil, unavailable("issuer_keys", err)
	}
	set, err := parseSet(f.body)
	if err != nil {
		return nil, unavailable("issuer_keys", err)
	}
	if f.ttl > 0 {
		_, err := v.cfg.keys.Apply(ctx, "", id, &exchangev2alpha1.VerifierKeyCache{
			Issuer: ti.GetIssuer(), JwksJson: f.body, FetchedAt: timestamppb.New(now),
		}, store.WithTTL(f.ttl))
		if err != nil {
			return nil, unavailable("store", err)
		}
	}
	return set, nil
}

// claims reads the claims of a token whose signature verified, and checks the ones every subject token needs: iss,
// sub and the times (RFC 7519 sections 4.1.1 to 4.1.7). The caller checks the rest.
func (v *Verifier) claims(payload []byte, now time.Time) (*Subject, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return nil, invalidRequest(reasonClaims)
	}
	bad := false
	text := func(name string) string {
		raw, ok := m[name]
		if !ok {
			return ""
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			bad = true
		}
		return s
	}
	integer := func(name string) *int64 {
		raw, ok := m[name]
		if !ok {
			return nil
		}
		n, err := strconv.ParseInt(string(raw), 10, 64)
		if err != nil || n < 0 {
			bad = true
			return nil
		}
		return &n
	}
	s := Subject{
		Issuer: text("iss"), Subject: text("sub"), ClientID: text("client_id"), JTI: text("jti"), SID: text("sid"),
		AuthTime: integer("auth_time"),
	}
	if raw, ok := m["aud"]; ok {
		// An access token has one audience (ADR 0017). A trusted issuer's may be an array; the caller reads it.
		var a string
		if json.Unmarshal(raw, &a) == nil {
			s.Audience = a
		}
	}
	if _, ok := m["acr"]; ok {
		a := text("acr")
		if a == "" {
			bad = true
		}
		s.ACR = &a
	}
	if raw, ok := m["amr"]; ok {
		if json.Unmarshal(raw, &s.AMR) != nil {
			bad = true
		}
		s.AMRPresent = true
	}
	exp, iat, nbf := integer("exp"), integer("iat"), integer("nbf")
	if bad || s.Issuer == "" || s.Subject == "" || exp == nil {
		return nil, invalidRequest(reasonClaims)
	}
	s.Exp = time.Unix(*exp, 0)
	if !s.Exp.After(now) {
		return nil, invalidRequest(reasonExpired)
	}
	if iat != nil {
		s.Issued = time.Unix(*iat, 0)
		if s.Issued.After(now.Add(skew)) {
			return nil, invalidRequest(reasonClaims)
		}
	}
	if nbf != nil && time.Unix(*nbf, 0).After(now.Add(skew)) {
		return nil, invalidRequest(reasonClaims)
	}
	return &s, nil
}
