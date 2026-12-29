package keyd

import (
	"context"
	"encoding/binary"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"sluis.id/actors/key/internal/envelope"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/registry"
	"sluis.id/kits/go/store"
)

// maxGrantLife is the longest a grant lives (ADR 0007, "Sealed grants": about 60 seconds).
const maxGrantLife = 60 * time.Second

// grantSkew is the clock skew key@ allows when it checks a grant's times against its own clock. A grant lives
// 60 s: without a bound on where the window sits, a grant issued a year ahead would stay valid for a year.
const grantSkew = 5 * time.Second

// grantBounded says whether the grant's window lies where a grant made now may lie: issued no later than now plus
// the skew, and expiring no later than now plus the life of a grant plus the skew.
func (s *Server) grantBounded(g *typev2alpha1.Grant) bool {
	now := s.now()
	return g.GetIssuedAt() != nil && g.GetExpiresAt() != nil &&
		!g.GetIssuedAt().AsTime().After(now.Add(grantSkew)) &&
		!g.GetExpiresAt().AsTime().After(now.Add(maxGrantLife+grantSkew))
}

// grantKind is the kind part of the address a grant is sealed at: tenant "-", kind "grant", id the decision id.
const grantKind = "grant"

// errBadGrant is a grant that does not open: malformed, or sealed by another key or at another address.
var errBadGrant = errors.New("keyd: the grant does not open")

// grantState holds a sealed grant and, once opened, the grant. An Open of many items opens it once.
type grantState struct {
	sealed []byte
	done   bool
	g      *typev2alpha1.Grant
	err    error
}

func newGrantState(sealed []byte) *grantState { return &grantState{sealed: sealed} }

func (s *Server) grantOf(ctx context.Context, st *grantState) (*typev2alpha1.Grant, error) {
	if !st.done {
		st.g, st.err = s.openGrant(ctx, st.sealed)
		st.done = true
	}
	return st.g, st.err
}

// checkGrant is the third check of ADR 0006: the grant must be sealed by this boundary, made for the caller,
// name the address's tenant (or every tenant), its KV store or its key of a program, name the operation and not be expired (ADR 0007, "Two
// independent checks"). A refusal is permission_denied/grant.
func (s *Server) checkGrant(ctx context.Context, st *grantState, caller, op, purpose string, of owner) error {
	ok, err := s.grantOK(ctx, st, caller, op, of)
	switch {
	case err != nil:
		return s.keyFailure(ctx, caller, op, purpose, of, err, false)
	case !ok:
		return s.refuseFor(ctx, caller, op, purpose, of, connect.CodePermissionDenied, reasonGrant, "grant")
	}
	return nil
}

// grantOK says whether the grant passes the checks of checkGrant, and refuses nothing and audits nothing: for the call
// that needs a grant only to make a key (mayMake), where a missing grant is the ordinary case of a key that exists.
// The error is a failure of the key lookup, never a verdict on the grant.
func (s *Server) grantOK(ctx context.Context, st *grantState, caller, op string, of owner) (bool, error) {
	if len(st.sealed) == 0 {
		return false, nil
	}
	g, err := s.grantOf(ctx, st)
	switch {
	case errors.Is(err, errBadGrant):
		return false, nil
	case err != nil:
		return false, err
	}
	switch {
	case g.GetBoundary() != s.cfg.Boundary,
		g.GetHolder() != caller,
		!grantNames(g, of),
		!slices.Contains(g.GetKeyOps(), op),
		g.GetExpiresAt() == nil || !g.GetExpiresAt().AsTime().After(s.now()),
		!s.grantBounded(g):
		return false, nil
	}
	return true, nil
}

// grantNames says whether the grant is for the owner of the key: the tenant, which "*" names too, or exactly the KV store,
// or exactly the key of a program, which nothing else names. A grant is for tenants, for KV stores or for keys of programs, and
// never for two of them (SealGrant), and one that holds two is good for none here: so a grant for a store opens no key of a
// tenant, a grant for a tenant, or for every tenant, opens no key of a store (ADR 0047, REQ-KV-003), and neither opens a key of a
// program, whose own grant opens nothing else (ADR 0093).
func grantNames(g *typev2alpha1.Grant, of owner) bool {
	if grantSubjects(g) != 1 {
		return false
	}
	switch {
	case of.store != "":
		return slices.Contains(g.GetStores(), of.store)
	case of.program != "":
		return slices.Contains(g.GetProgramKeys(), of.program)
	}
	return slices.Contains(g.GetTenants(), of.tenant) || slices.Contains(g.GetTenants(), "*")
}

// grantSubjects is how many of the three things that a grant can be for the grant names: tenants, KV stores and keys of programs.
func grantSubjects(g *typev2alpha1.Grant) (n int) {
	for _, names := range [][]string{g.GetTenants(), g.GetStores(), g.GetProgramKeys()} {
		if len(names) != 0 {
			n++
		}
	}
	return n
}

// mintTargetRE is the name of a target of MinterBounds.
var mintTargetRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// mintOnly says whether a grant that names a target names nothing else: it is for one adapter and one target, and opens no key
// and no item (ADR 0107).
func mintOnly(g *typev2alpha1.Grant) bool {
	return mintTargetRE.MatchString(g.GetMintTarget()) && len(g.GetTenants()) == 0 && len(g.GetStores()) == 0 &&
		len(g.GetProgramKeys()) == 0 &&
		len(g.GetStoreVerbs()) == 0 && len(g.GetKeyOps()) == 0
}

// mayMake says whether a call may make the data key of a tenant that has none. A tenant's first key is made only under a
// grant that names the tenant, for the operation and for the caller (the owner's decision of 2026-11-07: a name that nobody
// checked must not get a key by being named; ADR 0006, "Data keys"), and so is the first key of a KV store, under one that
// names the store, and each key of a program, under one that names the key. A boundary key is made on its first need, as
// before. A key that exists is used by rule alone where the purpose is checked by rule, so this decides only whether a missing
// key is made. The purposes `data`, `evidence`, `secret` and `program` check the grant before anything else; the others pass
// it here.
func (s *Server) mayMake(ctx context.Context, st *grantState, caller, op string, of owner) (bool, error) {
	if of == (owner{}) {
		return true, nil
	}
	return s.grantOK(ctx, st, caller, op, of)
}

// openGrant opens a sealed grant: the wire form is u16 length | decision_id | envelope, and the grant is bound to
// the address (tenant "-", kind "grant", id decision_id) of the boundary's grant key.
func (s *Server) openGrant(ctx context.Context, sealed []byte) (*typev2alpha1.Grant, error) {
	if len(sealed) < 2 {
		return nil, errBadGrant
	}
	n := int(binary.BigEndian.Uint16(sealed))
	if n == 0 || len(sealed) < 2+n+envelope.MinLen {
		return nil, errBadGrant
	}
	id, env := string(sealed[2:2+n]), sealed[2+n:]
	if strings.Contains(id, "/") || store.ValidateID(id) != nil {
		return nil, errBadGrant
	}
	h, err := envelope.ParseHeader(env)
	if err != nil || h.Purpose != envelope.CodeGrant {
		return nil, errBadGrant
	}
	var pt []byte
	err = s.withKey(ctx, keyRef{purpose: "grant", generation: h.Generation}, false, func(key []byte) error {
		var e error
		pt, e = envelope.Open(key, env, envelope.Address{Boundary: s.cfg.Boundary, Tenant: envelope.NoTenant, Kind: grantKind, ID: id})
		return e
	})
	switch {
	case errors.Is(err, envelope.ErrOpen), errors.Is(err, errNoKey):
		return nil, errBadGrant
	case err != nil:
		return nil, err
	}
	defer clear(pt)
	g := &typev2alpha1.Grant{}
	if err := proto.Unmarshal(pt, g); err != nil {
		return nil, errBadGrant
	}
	return g, nil
}

// SealGrant seals a grant that policy decided. Only policy may call it (the registry's rule for purpose grant).
func (s *Server) SealGrant(ctx context.Context, req *connect.Request[keyv2alpha1.SealGrantRequest]) (*connect.Response[keyv2alpha1.SealGrantResponse], error) {
	caller, err := s.callerOf(ctx, "seal")
	if err != nil {
		return nil, err
	}
	if !registry.KeyAllows(caller, registry.ScopeBoundary, "grant", "seal") {
		return nil, s.refuse(ctx, caller, "seal", "grant", "", connect.CodePermissionDenied, reasonRule, "purpose")
	}
	bad := func(path string) error {
		return s.refuse(ctx, caller, "seal", "grant", "", connect.CodeInvalidArgument, reasonSchema, path)
	}
	in := req.Msg.GetGrant()
	if in == nil {
		return nil, bad("grant")
	}
	g := proto.Clone(in).(*typev2alpha1.Grant)
	switch {
	case g.GetHolder() == "":
		return nil, bad("grant.holder")
	case g.GetMintTarget() != "" && !mintOnly(g):
		return nil, bad("grant.mint_target")
	case g.GetMintTarget() == "" && grantSubjects(g) == 0:
		return nil, bad("grant.tenants")
	case len(g.GetProgramKeys()) != 0 && grantSubjects(g) != 1, !programKeysOK(g.GetProgramKeys()):
		return nil, bad("grant.program_keys")
	case g.GetMintTarget() == "" && grantSubjects(g) != 1, !storesOK(g.GetStores()):
		return nil, bad("grant.stores")
	case len(g.GetTenants()) == 0 && slices.ContainsFunc(g.GetKeyOps(), func(op string) bool { return op != "seal" && op != "open" }):
		return nil, bad("grant.key_ops")
	case g.GetIssuedAt() == nil || g.GetExpiresAt() == nil:
		return nil, bad("grant.expires_at")
	}
	if life := g.GetExpiresAt().AsTime().Sub(g.GetIssuedAt().AsTime()); life <= 0 || life > maxGrantLife {
		return nil, bad("grant.expires_at")
	}
	if !s.grantBounded(g) { // a window that starts in the future, or ends later than a grant may live
		if g.GetIssuedAt().AsTime().After(s.now().Add(grantSkew)) {
			return nil, bad("grant.issued_at")
		}
		return nil, bad("grant.expires_at")
	}
	for _, t := range g.GetTenants() {
		if t != "*" && !validTenant(t) {
			return nil, bad("grant.tenants")
		}
	}
	id := g.GetDecisionId()
	if strings.Contains(id, "/") || store.ValidateID(id) != nil || len(id) > 0xFFFF {
		return nil, bad("grant.decision_id")
	}
	switch g.GetBoundary() {
	case "":
		g.Boundary = s.cfg.Boundary
	case s.cfg.Boundary:
	default:
		return nil, bad("grant.boundary")
	}
	pt, err := proto.MarshalOptions{Deterministic: true}.Marshal(g)
	if err != nil {
		return nil, bad("grant")
	}
	defer clear(pt)
	var env []byte
	ref := keyRef{purpose: "grant", generation: sealGeneration}
	err = s.withKey(ctx, ref, true, func(key []byte) error {
		e := s.lasting(ref)
		if e != nil {
			return e
		}
		env, e = envelope.Seal(key, envelope.CodeGrant, sealGeneration,
			envelope.Address{Boundary: s.cfg.Boundary, Tenant: envelope.NoTenant, Kind: grantKind, ID: id}, pt)
		return e
	})
	if err != nil {
		return nil, s.keyFailure(ctx, caller, "seal", "grant", owner{}, err, false)
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(id))) //nolint:gosec // bounded above
	out = append(out, id...)
	out = append(out, env...)
	return connect.NewResponse(&keyv2alpha1.SealGrantResponse{SealedGrant: out}), nil
}

// OpenGrant opens a sealed grant for the actors that verify one (store@, signer, ca, the minters). It refuses an
// expired grant. It does not check the holder: the caller checks that the grant was made for whom it says.
func (s *Server) OpenGrant(ctx context.Context, req *connect.Request[keyv2alpha1.OpenGrantRequest]) (*connect.Response[keyv2alpha1.OpenGrantResponse], error) {
	caller, err := s.callerOf(ctx, "open")
	if err != nil {
		return nil, err
	}
	if !registry.KeyAllows(caller, registry.ScopeBoundary, "grant", "open") {
		return nil, s.refuse(ctx, caller, "open", "grant", "", connect.CodePermissionDenied, reasonRule, "purpose")
	}
	g, err := s.openGrant(ctx, req.Msg.GetSealedGrant())
	switch {
	case errors.Is(err, errBadGrant):
		return nil, s.refuse(ctx, caller, "open", "grant", "", connect.CodePermissionDenied, reasonGrant, "sealed_grant")
	case err != nil:
		return nil, s.keyFailure(ctx, caller, "open", "grant", owner{}, err, false)
	}
	if !s.grantBounded(g) {
		return nil, s.refuse(ctx, caller, "open", "grant", "", connect.CodePermissionDenied, reasonGrant, "sealed_grant")
	}
	if !g.GetExpiresAt().AsTime().After(s.now()) {
		return nil, s.refuse(ctx, caller, "open", "grant", "", connect.CodeFailedPrecondition, reasonExpired, "sealed_grant")
	}
	return connect.NewResponse(&keyv2alpha1.OpenGrantResponse{Grant: g}), nil
}
