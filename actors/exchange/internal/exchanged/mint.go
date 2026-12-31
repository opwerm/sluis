package exchanged

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strconv"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
	integrationv2alpha1 "sluis.id/gen/go/sluis/integration/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// policyMint is the question about a program and a target (ADR 0107).
const policyMint = "credential.mint"

// maxKeyLife is the longest life of a key that this actor passes on: the longest that a target can say.
const maxKeyLife = 12 * time.Hour

// keyLifeSlack is how far the clocks may differ: the end of a key counts from the time of policy's decision, and this actor's
// clock may be a little behind that one.
const keyLifeSlack = 5 * time.Second

// targetRE is the name of a mint target.
var targetRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Key gives a program a short-lived key for a target (ADR 0107). The program shows its Kubernetes token, policy decides, and
// the adapter of the target makes the key. exchange never sees the parent key: what policy seals is for the adapter alone.
//
// Every refusal is the one answer, so a program cannot learn which targets there are. The record says why. The one other answer
// is that of the limit of a caller, which says nothing about a target: it is counted before policy is asked.
func (s *Service) Key(ctx context.Context, req *connect.Request[exchangev2alpha1.KeyRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	a := &attempt{key: true}
	if targetRE.MatchString(req.Msg.GetTarget()) {
		a.target = req.Msg.GetTarget() // only a value that has the shape of a name is recorded
	}
	out, err := s.runKey(ctx, req.Msg, a)
	if aerr := s.audit(ctx, a, err); aerr != nil && err == nil {
		return nil, aerr
	}
	var r *refused
	var o *outage
	switch {
	case err == nil:
		return connect.NewResponse(out), nil
	case errors.As(err, &r):
		if r.reason == reasonRateLimit {
			return connect.NewResponse(keyLimited(r.wait)), nil
		}
		return connect.NewResponse(keyRefusal()), nil
	case errors.As(err, &o):
		slog.Error("exchange: a dependency did not answer", "dependency", o.reason)
		return nil, refusal.New(connect.CodeUnavailable, o.reason, "")
	}
	slog.Error("exchange: internal error", "reason", reasonOf(err))
	return nil, refusal.New(connect.CodeInternal, "internal", "")
}

func (s *Service) runKey(ctx context.Context, r *exchangev2alpha1.KeyRequest, a *attempt) (*typev2alpha1.HttpReply, error) {
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("store", err)
	}
	tenant, err := TenantOf(b)
	if err != nil {
		return nil, unavailable("config", err)
	}
	a.tenant = tenant.ID
	subject, err := s.verifier.Verify(ctx, r.GetAuthorization(), b)
	a.subject = subject
	if err != nil {
		return nil, err
	}
	// A person's token, and a proof of another kind, gets no key here, whatever policy says.
	if subject.Kind != KindK8sSA || subject.K8s == nil {
		return nil, invalidRequest(reasonProofKind)
	}
	w := subject.K8s
	if wait, ok := s.keys.take(workload{w.Cluster, w.Namespace, w.ServiceAccount}, s.now()); !ok {
		return nil, &refused{code: codeInvalidRequest, reason: reasonRateLimit, wait: wait}
	}
	if a.target == "" {
		return nil, invalidTarget(reasonTarget)
	}
	res, err := s.opts.Policy.Decide(ctx, connect.NewRequest(&policyv2alpha1.DecideRequest{
		Action:   policyMint,
		Resource: &policyv2alpha1.EntityRef{Type: "MintTarget", Id: a.target},
		// No principal: policy alone names the workload, of these facts and of its own trust domain.
		Workload: &policyv2alpha1.WorkloadFacts{Cluster: w.Cluster, Namespace: w.Namespace, ServiceAccount: w.ServiceAccount},
	}))
	if err != nil {
		return nil, unavailable("policy", err)
	}
	a.decision = decisionOf(res.Msg)
	if !a.decision.allowed {
		return nil, invalidTarget(reasonPolicy)
	}
	made, err := s.opts.Minter.Mint(ctx, connect.NewRequest(&integrationv2alpha1.MintRequest{
		SealedGrant: res.Msg.GetSealedGrant(), Target: a.target,
	}))
	if err != nil {
		return nil, unavailable("minter", err)
	}
	k := made.Msg
	left := k.GetExpiresAt().AsTime().Sub(s.now())
	if k.GetAccessKeyId() == "" || k.GetSecretAccessKey() == "" || k.GetSessionToken() == "" || left <= 0 || left > maxKeyLife+keyLifeSlack {
		// A key without a session token would be the parent key itself, and one without an end would never be renewed.
		return nil, unavailable("minter", errors.New("the adapter answered with no short-lived key"))
	}
	a.keyExpires = k.GetExpiresAt().AsTime()
	return keyReply(k), nil
}

// keyReply is the answer of the container credentials endpoint, as every AWS SDK reads it.
func keyReply(k *integrationv2alpha1.MintResponse) *typev2alpha1.HttpReply {
	return reply(200, struct {
		ID      string `json:"AccessKeyId"`
		Secret  string `json:"SecretAccessKey"`
		Token   string `json:"Token"`
		Expires string `json:"Expiration"`
	}{k.GetAccessKeyId(), k.GetSecretAccessKey(), k.GetSessionToken(), k.GetExpiresAt().AsTime().UTC().Format(time.RFC3339)})
}

// keyRefusal is the one answer to a program that gets no key. The SDKs print the code and the message in their own error,
// so the text says where to look. They do not ask again at once after a 403.
func keyRefusal() *typev2alpha1.HttpReply {
	return reply(403, struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}{"AccessDenied", "sluis gives no key for this target to this program. The audit log says why."})
}

// keyLimited is the answer to a workload that asks more often than its limit (keylimit.go).
func keyLimited(wait time.Duration) *typev2alpha1.HttpReply {
	seconds := max(1, int64((wait+time.Second-1)/time.Second))
	return reply(429, struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}{"TooManyRequests", "This program asked sluis for keys too often. Ask again after the time in Retry-After."},
		&typev2alpha1.Header{Name: "Retry-After", Value: strconv.FormatInt(seconds, 10)})
}
