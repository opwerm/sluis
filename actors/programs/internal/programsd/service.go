package programsd

import (
	"context"

	"connectrpc.com/connect"

	sealv1alpha1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
)

// unlistedPolicy is the built-in policy that forbids what no ProgramKeys document lists (actors/policy, schema.rs).
const unlistedPolicy = "builtin-program-key-unlisted"

// envelopeCode is the octet that names the purpose in an envelope of key@ (actors/key, package envelope: CodeProgram).
const envelopeCode = 0x08

// service is the part of atoom's seal contract that sluis serves (ADR 0093). The calls it does not name are refused by
// onlyServed, and by the embedded handler if they came through.
type service struct {
	sealv1alpha1connect.UnimplementedSealServiceHandler
	s *Server
}

// onlyServed is around every call whose message was read. It refuses the calls of the contract that sluis does not serve.
func (s *Server) onlyServed(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		c := callFrom(ctx)
		if c == nil {
			return nil, waits(wordKeys) // no caller: the gate was not passed
		}
		c.reached = true
		switch req.Spec().Procedure {
		case sealv1alpha1connect.SealServiceSealProcedure, sealv1alpha1connect.SealServiceOpenProcedure, sealv1alpha1connect.SealServiceCapabilitiesProcedure:
			return next(ctx, req)
		}
		return nil, s.deny(ctx, c, connect.CodeUnimplemented, wordUnimplemented, "", fact{why: wordUnimplemented})
	}
}

// Capabilities says what is served: the purpose `program`, to an identity that a ProgramKeys document names, and nothing to
// any other. It uses no key and is not recorded.
func (v service) Capabilities(ctx context.Context, _ *connect.Request[sealv1alpha1.CapabilitiesRequest]) (*connect.Response[sealv1alpha1.CapabilitiesResponse], error) {
	c := callFrom(ctx)
	known, err := v.s.cfg.Known(ctx, c.who)
	if err != nil {
		return nil, v.s.wait(c, v.s.cfg.unread(), "store", err)
	}
	out := &sealv1alpha1.CapabilitiesResponse{}
	if known {
		out.Purposes = []*sealv1alpha1.PurposeInfo{{Name: purposeProgram, Use: sealv1alpha1.Use_USE_SEAL, Code: envelopeCode}}
	}
	return connect.NewResponse(out), nil
}

// formFault is a mistake in a message: the word and the field.
type formFault struct{ word, path string }

// itemForm checks the purpose, the scope and the address of a value.
func itemForm(purpose, scope string, address []string, at string) *formFault {
	if purpose != purposeProgram {
		return &formFault{wordPurpose, at + "purpose"}
	}
	if _, _, ok := splitScope(scope); !ok {
		return &formFault{wordScope, at + "scope"}
	}
	if !addressOK(address) {
		return &formFault{wordAddress, at + "address"}
	}
	return nil
}

// Seal seals a value under a key of a program.
func (v service) Seal(ctx context.Context, req *connect.Request[sealv1alpha1.SealRequest]) (*connect.Response[sealv1alpha1.SealResponse], error) {
	s, c, m := v.s, callFrom(ctx), req.Msg
	c.wipe(m.GetPlaintext())
	bad := itemForm(m.GetPurpose(), m.GetScope(), m.GetAddress(), "")
	if bad == nil && len(m.GetAuthorization()) > 0 {
		bad = &formFault{wordAuthorization, "authorization"}
	}
	if bad != nil {
		return nil, s.malformed(ctx, c, bad, []string{m.GetScope()})
	}
	keys := []string{m.GetScope()}
	d, err := s.decide(ctx, c, opSeal, keys)
	if err != nil {
		return nil, err
	}
	res, kerr := s.keys.Seal(ctx, connect.NewRequest(&keyv2alpha1.SealRequest{
		Purpose: purposeProgram, Address: &typev2alpha1.Address{Kind: kindProgram, Id: addressID(m.GetScope(), m.GetAddress())},
		Plaintext: m.GetPlaintext(), Grant: d.grant,
	}))
	if kerr == nil && len(res.Msg.GetEnvelope()) == 0 {
		kerr = errNoAnswer
	}
	if err := s.finish(ctx, c, opSeal, keys, d, kerr); err != nil {
		return nil, err
	}
	return connect.NewResponse(&sealv1alpha1.SealResponse{Envelope: res.Msg.GetEnvelope()}), nil
}

// Open opens a batch of values, all or none.
func (v service) Open(ctx context.Context, req *connect.Request[sealv1alpha1.OpenRequest]) (*connect.Response[sealv1alpha1.OpenResponse], error) {
	s, c, m := v.s, callFrom(ctx), req.Msg
	named := make([]string, 0, min(len(m.GetItems()), maxItems))
	var bad *formFault
	switch n := len(m.GetItems()); {
	case n < 1 || n > maxItems:
		bad = &formFault{wordItems, "items"}
	case len(m.GetAuthorization()) > 0:
		bad = &formFault{wordAuthorization, "authorization"}
	}
	items := make([]*keyv2alpha1.OpenItem, 0, cap(named))
	for _, it := range m.GetItems()[:cap(named)] {
		named = append(named, it.GetScope())
		if bad == nil {
			bad = itemForm(it.GetPurpose(), it.GetScope(), it.GetAddress(), "items.")
		}
		if bad == nil {
			items = append(items, &keyv2alpha1.OpenItem{
				Purpose: purposeProgram, Address: &typev2alpha1.Address{Kind: kindProgram, Id: addressID(it.GetScope(), it.GetAddress())},
				Envelope: it.GetEnvelope(),
			})
		}
	}
	if bad != nil {
		return nil, s.malformed(ctx, c, bad, named)
	}
	keys := once(named)
	d, err := s.decide(ctx, c, opOpen, keys)
	if err != nil {
		return nil, err
	}
	res, kerr := s.keys.Open(ctx, connect.NewRequest(&keyv2alpha1.OpenRequest{Items: items, Grant: d.grant}))
	if kerr == nil {
		c.wipe(res.Msg.GetPlaintexts()...)
		if len(res.Msg.GetPlaintexts()) != len(items) {
			kerr = errNoAnswer
		}
	}
	// The record is durable before the answer exists: without it no value leaves.
	if err := s.finish(ctx, c, opOpen, keys, d, kerr); err != nil {
		return nil, err
	}
	return connect.NewResponse(&sealv1alpha1.OpenResponse{Plaintexts: res.Msg.GetPlaintexts()}), nil
}

// malformed refuses a message with a mistake. The record names the keys that have the form of one.
func (s *Server) malformed(ctx context.Context, c *call, bad *formFault, named []string) error {
	var keys []string
	for _, k := range once(named) {
		if _, _, ok := splitScope(k); ok {
			keys = append(keys, k)
		}
	}
	return s.deny(ctx, c, connect.CodeInvalidArgument, bad.word, bad.path, fact{why: bad.word, keys: keys})
}

// allowed is a decision that lets a call go on.
type allowed struct {
	grant []byte
	ref   *audit.PolicyRef
}

// errNoAnswer is an answer of a dependency that is none.
var errNoAnswer = refusal.New(connect.CodeInternal, "answer", "")

// decide says whether the caller may do an operation with every one of the keys. Two parts of sluis must agree: the documents
// as this actor reads them now, and policy, which may forbid more and gives the grant that key@ asks for.
func (s *Server) decide(ctx context.Context, c *call, op operation, keys []string) (*allowed, error) {
	listed, err := s.cfg.Listed(ctx, c.who, op, keys)
	if err != nil {
		return nil, s.wait(c, s.cfg.unread(), "store", err)
	}
	if !listed {
		return nil, s.deny(ctx, c, connect.CodePermissionDenied, wordRule, "", fact{why: "unlisted", keys: keys})
	}
	res, err := s.policy.Decide(ctx, connect.NewRequest(&policyv2alpha1.DecideRequest{
		Action:      op.asks,
		Workload:    &policyv2alpha1.WorkloadFacts{Cluster: c.who.cluster, Namespace: c.who.namespace, ServiceAccount: c.who.serviceAccount},
		ProgramKeys: keys,
		GrantKeyOps: []string{op.grants},
	}))
	if err != nil {
		return nil, s.waitFor(c, policyFailure(err), "policy", err)
	}
	d, ref := res.Msg, decisionRef(res.Msg)
	switch {
	case ref == nil || d.GetWorkloadId() != c.who.id:
		// It decided on somebody else, or on nobody: another trust domain than ours, for as long as one of us is behind.
		return nil, s.wait(c, wordPolicy, "policy", errNoAnswer)
	case d.GetDecision() == policyv2alpha1.Decision_ALLOW && len(d.GetSealedGrant()) > 0:
		return &allowed{grant: d.GetSealedGrant(), ref: ref}, nil
	case d.GetDecision() == policyv2alpha1.Decision_DENY && forbids(d.GetReasons()):
		return nil, s.deny(ctx, c, connect.CodePermissionDenied, wordRule, "", fact{why: "policy", keys: keys, policy: ref})
	}
	return nil, s.wait(c, wordPolicy, "policy", errNoAnswer)
}

// forbids says whether a denial is a rule's. The documents list the keys, or policy was not asked. So a denial for the reason
// alone that they are not listed is a policy with older documents, and one that names no rule is a rule that failed. Neither may
// stop a program for good.
func forbids(reasons []*policyv2alpha1.Reason) bool {
	for _, r := range reasons {
		if r.GetPolicyId() != unlistedPolicy {
			return true
		}
	}
	return false
}

// finish records how a call that was allowed ended, and returns what the caller is told in place of the answer, or nil.
func (s *Server) finish(ctx context.Context, c *call, op operation, keys []string, d *allowed, failed error) error {
	f := fact{action: op.action, keys: keys, policy: d.ref}
	var told *connect.Error
	if failed != nil {
		told = keyFailure(failed)
		f.word, _ = refusal.Reason(told)
	}
	if err := s.record(ctx, c, f); err != nil {
		return err
	}
	switch {
	case told == nil:
		return nil
	case connect.CodeOf(told) == connect.CodeUnavailable:
		return s.waitFor(c, told, "key", failed)
	}
	return told
}

// wait is an answer `unavailable` for a dependency that did not do its part.
func (s *Server) wait(c *call, word, dependency string, cause error) error {
	return s.waitFor(c, waits(word), dependency, cause)
}

func (s *Server) waitFor(c *call, told *connect.Error, dependency string, cause error) error {
	word, _ := refusal.Reason(told)
	s.lines.Note(word+"/"+dependency, logLine{"a call must wait", append([]any{"reason", word, "dependency", dependency, "method", c.method}, causeOf(cause)...)})
	return told
}
