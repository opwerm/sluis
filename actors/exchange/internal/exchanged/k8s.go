package exchanged

import (
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/k8stoken"
)

// K8sWorkload is the verified identity of a program in a Kubernetes cluster (kits/go/k8stoken; ADR 0109).
type K8sWorkload = k8stoken.Workload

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
	if !k8stoken.OnlyAudience(aud, ti.GetAudiences()...) {
		return s, invalidRequest(reasonTokenAudience)
	}
	if !k8stoken.ShortLived(s.Issued, s.Exp) {
		return s, invalidRequest(reasonTokenLife)
	}
	return s, nil
}

// readK8s reads who the workload of a verified token is, and its `aud`.
func readK8s(payload []byte, ti *configv2alpha1.TrustedIssuer, b *configv2alpha1.Boundary) (*K8sWorkload, json.RawMessage, error) {
	w, aud, err := k8stoken.Read(payload, k8stoken.Issuer{Issuer: ti.GetIssuer(), Cluster: ti.GetCluster(), TrustDomain: b.GetTrustDomain()})
	if err == nil {
		return w, aud, nil
	}
	if cause := k8stoken.NoName(err); cause != nil {
		slog.Error("exchange: a workload has no name", "cluster", ti.GetCluster(), "error", cause)
	}
	if errors.Is(err, k8stoken.ErrNotBound) {
		return nil, nil, invalidRequest(reasonNotBound)
	}
	return nil, nil, invalidRequest(reasonClaims)
}

// unknownKey logs a key id that an entry with its own keys does not hold, with a limit for each issuer.
func (v *Verifier) unknownKey(ti *configv2alpha1.TrustedIssuer, kid string) {
	if text, silent, ok := v.unknown.Warn(ti.GetIssuer(), ti.GetKeys(), kid, v.now()); ok {
		slog.Warn("exchange: a token names a key that its trust entry does not hold", "issuer", ti.GetIssuer(), "kid", text, "not_logged", silent)
	}
}
