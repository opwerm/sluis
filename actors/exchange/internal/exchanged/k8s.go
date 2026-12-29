package exchanged

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/go-jose/go-jose/v4"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/subject"
)

// maxK8sLife is the longest life of a Kubernetes ServiceAccount token, from iat to exp (ADR 0109). The token may be shown
// more than once, so its life bounds what a copy is worth. An hour is what the kubelet asks for by default.
const maxK8sLife = time.Hour

// K8sWorkload is the verified identity of a program in a Kubernetes cluster: the claims of its projected ServiceAccount
// token, and the name of the cluster, which the trust entry gives (ADR 0109).
type K8sWorkload struct {
	// ID is the SPIFFE ID, `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<name>` (ADR 0022).
	ID             string
	Cluster        string
	Namespace      string
	ServiceAccount string
	// Pod and PodUID name the pod that the token is bound to. They are for the audit record: the pod is not part of who the
	// workload is.
	Pod, PodUID string
	// Proof is the SHA-384 of the issuer and the jti in lower-case hexadecimal: two uses of one token have the same one, and
	// it gives neither away.
	Proof string
}

// k8sName is an object that a token names.
type k8sName struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// k8sUID is the form of a pod's UID that a record takes. The API server makes a UUID.
var k8sUID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// k8sObjectName says whether a name is one that the API server gives an object: a DNS subdomain (RFC 1123), at most 253
// characters. A name beyond it would fit neither the workload's ID nor the audit record, and the record would be lost.
func k8sObjectName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// verifyK8s checks what a Kubernetes ServiceAccount token must be beyond its signature (ADR 0109). A token of this kind is
// not marked as used, because the kubelet leaves one token in the file for most of its life, so in exchange it must be for
// sluis alone, live for an hour at most and be bound to a pod.
//
// Who the workload is comes first: every later refusal, that of an expired token too, comes with the Subject, so that its
// record names the workload.
func (v *Verifier) verifyK8s(payload []byte, ti *configv2alpha1.TrustedIssuer, b *configv2alpha1.Boundary, now time.Time) (*Subject, error) {
	w, aud, err := readK8s(payload, ti, b)
	if err != nil {
		return nil, err
	}
	s, err := v.claims(payload, now)
	if err != nil {
		return &Subject{Kind: KindK8sSA, K8s: w}, err
	}
	s.Kind, s.K8s = KindK8sSA, w
	if !onlyAudience(aud, ti.GetAudiences()) {
		return s, invalidRequest(reasonTokenAudience)
	}
	if s.Issued.IsZero() || s.Exp.Sub(s.Issued) > maxK8sLife {
		return s, invalidRequest(reasonTokenLife)
	}
	return s, nil
}

// readK8s reads who the workload of a verified token is, and its `aud`.
func readK8s(payload []byte, ti *configv2alpha1.TrustedIssuer, b *configv2alpha1.Boundary) (*K8sWorkload, json.RawMessage, error) {
	var m struct {
		Iss string          `json:"iss"`
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
		JTI string          `json:"jti"`
		K8s struct {
			Namespace      string  `json:"namespace"`
			Pod            k8sName `json:"pod"`
			ServiceAccount k8sName `json:"serviceaccount"`
		} `json:"kubernetes.io"`
	}
	if json.Unmarshal(payload, &m) != nil || m.Iss != ti.GetIssuer() {
		return nil, nil, invalidRequest(reasonClaims)
	}
	k := m.K8s
	// The API server writes the same names in `sub`. A token whose two halves disagree is not one of its tokens.
	if !k8sObjectName(k.Namespace) || !k8sObjectName(k.ServiceAccount.Name) ||
		m.Sub != "system:serviceaccount:"+k.Namespace+":"+k.ServiceAccount.Name {
		return nil, nil, invalidRequest(reasonClaims)
	}
	id, err := subject.ServiceAccountID(b.GetTrustDomain(), ti.GetCluster(), k.Namespace, k.ServiceAccount.Name)
	if err != nil {
		// The loader refuses an entry without a cluster and a boundary without a trust domain, so what is left is a name of
		// dots, which no Kubernetes object has.
		slog.Error("exchange: a workload has no name", "cluster", ti.GetCluster(), "error", err)
		return nil, nil, invalidRequest(reasonClaims)
	}
	// A record needs the pod and the jti, so a token without them is refused with no workload in its record.
	if k.Pod.Name == "" || k.Pod.UID == "" || m.JTI == "" {
		return nil, nil, invalidRequest(reasonNotBound)
	}
	if !k8sObjectName(k.Pod.Name) || !k8sUID.MatchString(k.Pod.UID) {
		return nil, nil, invalidRequest(reasonClaims)
	}
	h := sha512.New384()
	h.Write([]byte(m.Iss))
	h.Write([]byte{0})
	h.Write([]byte(m.JTI))
	return &K8sWorkload{
		ID: id, Cluster: ti.GetCluster(), Namespace: k.Namespace, ServiceAccount: k.ServiceAccount.Name,
		Pod: k.Pod.Name, PodUID: k.Pod.UID, Proof: hex.EncodeToString(h.Sum(nil)),
	}, m.Aud, nil
}

// plainClaims says whether no object of a payload has two members whose names differ in nothing but case, or in nothing at
// all. RFC 7519 section 4 lets a reader refuse a claim that is there twice, and Go would take the last one.
func plainClaims(payload []byte) bool {
	d := json.NewDecoder(bytes.NewReader(payload))
	return plainValue(d, 0)
}

// maxClaimDepth is how deep the claims of a proof may be nested. The API server and GitHub nest three.
const maxClaimDepth = 16

func plainValue(d *json.Decoder, depth int) bool {
	t, err := d.Token()
	if err != nil || depth > maxClaimDepth {
		return false
	}
	open, ok := t.(json.Delim)
	if !ok {
		return true
	}
	seen := map[string]bool{}
	for d.More() {
		if open == '{' {
			t, err := d.Token()
			name, ok := t.(string)
			if err != nil || !ok {
				return false
			}
			// encoding/json finds a member by strings.EqualFold.
			name = foldName(name)
			if seen[name] {
				return false
			}
			seen[name] = true
		}
		if !plainValue(d, depth+1) {
			return false
		}
	}
	_, err = d.Token() // the closing delimiter
	return err == nil
}

// foldName gives names that strings.EqualFold holds equal the same form: each rune becomes the smallest of its fold orbit.
func foldName(s string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, s)
}

// onlyAudience says whether an `aud`, a string or an array (RFC 7519 section 4.1.3), is exactly one accepted audience. A
// token for a second audience can be shown there too, and whoever receives it there could use it here.
func onlyAudience(aud json.RawMessage, accepted []string) bool {
	var one string
	if json.Unmarshal(aud, &one) == nil {
		return contains(accepted, one)
	}
	var many []string
	return json.Unmarshal(aud, &many) == nil && len(many) == 1 && contains(accepted, many[0])
}

// declaredKeys is the key set that a trust entry holds (ADR 0109). The loader has checked each key; parseSet is the reader
// of a fetched set, so both are held to the same rules.
func declaredKeys(keys []*configv2alpha1.TrustedKey) (*jose.JSONWebKeySet, error) {
	type jwk struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		N   string `json:"n,omitempty"`
		E   string `json:"e,omitempty"`
		Crv string `json:"crv,omitempty"`
		X   string `json:"x,omitempty"`
		Y   string `json:"y,omitempty"`
		Alg string `json:"alg,omitempty"`
		Use string `json:"use,omitempty"`
	}
	set := struct {
		Keys []jwk `json:"keys"`
	}{}
	for _, k := range keys {
		set.Keys = append(set.Keys, jwk{
			Kid: k.GetKid(), Kty: k.GetKty(), N: k.GetN(), E: k.GetE(), Crv: k.GetCrv(), X: k.GetX(), Y: k.GetY(),
			Alg: k.GetAlg(), Use: k.GetUse(),
		})
	}
	doc, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}
	return parseSet(doc)
}

// unknownKid is the state of the warnings about one issuer.
type unknownKid struct {
	at     time.Time
	silent int // the tokens since then that were not logged
}

// unknownKey logs a key id that an entry with its own keys does not hold: the issuer has a new key, and its tokens are
// refused until the configuration holds it (ADR 0109). The token did not verify, so anybody can send one: an issuer is
// logged once in refetchGap, with the number of tokens left out, and a long id is left out.
func (v *Verifier) unknownKey(ti *configv2alpha1.TrustedIssuer, kid string) {
	if len(ti.GetKeys()) == 0 || kid == "" {
		return
	}
	for _, k := range ti.GetKeys() {
		if k.GetKid() == kid {
			return
		}
	}
	if len(kid) > 128 {
		kid = "(longer than 128 characters)"
	}
	now := v.now()
	v.mu.Lock()
	u, seen := v.unknown[ti.GetIssuer()]
	if seen && now.Sub(u.at) < refetchGap {
		u.silent++
		v.unknown[ti.GetIssuer()] = u
		v.mu.Unlock()
		return
	}
	v.unknown[ti.GetIssuer()] = unknownKid{at: now}
	v.mu.Unlock()
	slog.Warn("exchange: a token names a key that its trust entry does not hold", "issuer", ti.GetIssuer(), "kid", kid, "not_logged", u.silent)
}
