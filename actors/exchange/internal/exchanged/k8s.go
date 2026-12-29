package exchanged

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"time"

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

// verifyK8s checks what a Kubernetes ServiceAccount token must be beyond its signature, issuer and times (ADR 0109). A
// token of this kind is not marked as used, because the kubelet leaves one token in the file for most of its life, so in
// exchange it must be for sluis alone, live for an hour at most and be bound to a pod.
//
// Once the workload is known a refusal comes with the Subject, so that its record names the workload.
func verifyK8s(s *Subject, payload []byte, ti *configv2alpha1.TrustedIssuer, b *configv2alpha1.Boundary) (*Subject, error) {
	var m struct {
		Aud json.RawMessage `json:"aud"`
		K8s struct {
			Namespace      string  `json:"namespace"`
			Pod            k8sName `json:"pod"`
			ServiceAccount k8sName `json:"serviceaccount"`
		} `json:"kubernetes.io"`
	}
	if json.Unmarshal(payload, &m) != nil {
		return nil, invalidRequest(reasonClaims)
	}
	k := m.K8s
	// The API server writes the same names in `sub`. A token whose two halves disagree is not one of its tokens.
	if k.Namespace == "" || k.ServiceAccount.Name == "" ||
		s.Subject != "system:serviceaccount:"+k.Namespace+":"+k.ServiceAccount.Name {
		return nil, invalidRequest(reasonClaims)
	}
	id, err := subject.ServiceAccountID(b.GetTrustDomain(), ti.GetCluster(), k.Namespace, k.ServiceAccount.Name)
	if err != nil {
		// The loader refuses an entry without a cluster and a boundary without a trust domain, so what is left is a name in
		// the token that no Kubernetes object has.
		slog.Error("exchange: a workload has no name", "cluster", ti.GetCluster(), "error", err)
		return nil, invalidRequest(reasonClaims)
	}
	// A record needs the pod and the jti, so a token without them is refused with no workload in its record.
	if k.Pod.Name == "" || k.Pod.UID == "" || s.JTI == "" {
		return nil, invalidRequest(reasonNotBound)
	}
	h := sha512.New384()
	h.Write([]byte(s.Issuer))
	h.Write([]byte{0})
	h.Write([]byte(s.JTI))
	s.K8s = &K8sWorkload{
		ID: id, Cluster: ti.GetCluster(), Namespace: k.Namespace, ServiceAccount: k.ServiceAccount.Name,
		Pod: k.Pod.Name, PodUID: k.Pod.UID, Proof: hex.EncodeToString(h.Sum(nil)),
	}
	if !onlyAudience(m.Aud, ti.GetAudiences()) {
		return s, invalidRequest(reasonTokenAudience)
	}
	if s.Issued.IsZero() || s.Exp.Sub(s.Issued) > maxK8sLife {
		return s, invalidRequest(reasonTokenLife)
	}
	return s, nil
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

// unknownKey logs a key id that an entry with its own keys does not hold: the issuer has a new key, and its tokens are
// refused until the configuration holds it (ADR 0109). The id is not verified, so a long one is left out.
func unknownKey(ti *configv2alpha1.TrustedIssuer, kid string) {
	if len(ti.GetKeys()) == 0 || kid == "" || len(kid) > 128 {
		return
	}
	for _, k := range ti.GetKeys() {
		if k.GetKid() == kid {
			return
		}
	}
	slog.Warn("exchange: a token names a key that its trust entry does not hold", "issuer", ti.GetIssuer(), "kid", kid)
}
