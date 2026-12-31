package keyd

import (
	"context"
	"errors"
	"log/slog"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"sluis.id/actors/key/internal/envelope"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/registry"
	"sluis.id/kits/go/store"
)

// sealGeneration is the first generation of a data key. `mac` uses no other; every key that seals is used at the newest generation
// that has a wrap (sealsAtNewest, generationOf), and `pseudonym` at its month. A rotation by count (ADR 0006, "Rotation") is not
// built yet; Open takes the generation from the envelope.
const sealGeneration = 1

// maxOpenItems is the most envelopes one Open takes.
const maxOpenItems = 64

// sealable returns the envelope code of a purpose that Seal and Open take. The purpose grant is not one: a
// grant is sealed by SealGrant, which checks what a grant may hold, and opened by OpenGrant.
func sealable(purpose string) (byte, bool) {
	if purpose == "grant" {
		return 0, false
	}
	return envelope.Code(purpose)
}

// tenantFits says whether the address's tenant ("" for none) fits the purpose: cookies and grants are the boundary's, a KV
// store and a key of a program have no tenant, and evidence and chains are a tenant's. Data is either (ADR 0006, "Data keys").
func tenantFits(purpose, tenant string) bool {
	switch purpose {
	case "cookie", "grant", secretPurpose, programPurpose:
		return tenant == ""
	case "evidence", "chain", "credential":
		return tenant != ""
	}
	return true
}

// kindFits says whether the kind of the address fits the purpose, both ways: the credential key seals the StaffPasskey and
// nothing else, so the one actor that holds the rule cannot make it a second `data` key; and the StaffPasskey is sealed
// under the credential key and no other, so an actor with the `data` rule (session and exchange hold it) cannot seal a
// forgery of it under `data` or open one. The key of a KV store seals the two kinds of a store in the same way: nothing else
// under it, and neither of them under another key (ADR 0047). So does a key of a program the addresses of programs (ADR 0093):
// no kind of the store is sealed under it. Every other pair is free.
func kindFits(purpose, kind string) bool {
	return (purpose == "credential") == (kind == credentialKind) &&
		(purpose == secretPurpose) == (kind == kvSecretKind || kind == kvVersionKind) &&
		(purpose == programPurpose) == (kind == programKind)
}

// credentialKind is the segment of the kind that the credential purpose seals.
const credentialKind = "staff-passkey"

// scopeOf is the scope of the key a Seal or Open names, for the rule check: cookies and grants are the boundary's,
// evidence and chains are a tenant's, and data is the tenant's when the address has a tenant and the boundary's
// when it has none (ADR 0006, "Data keys"). The rule is about the key in its scope: a right to the tenant `data`
// key is no right to the boundary `data` key. A purpose in a scope that does not fit it is refused by tenantFits
// after the rule, as before.
func scopeOf(purpose string, address *typev2alpha1.Address) string {
	switch purpose {
	case "cookie", "grant":
		return registry.ScopeBoundary
	case secretPurpose:
		return registry.ScopeKvStore
	case programPurpose:
		return registry.ScopeProgramKey
	case "evidence", "chain", "credential":
		return registry.ScopeTenant
	}
	if address.GetTenant() == "" {
		return registry.ScopeBoundary
	}
	return registry.ScopeTenant
}

// needsGrant says whether a call needs a grant (D-5): a tenant's data or evidence, a KV store's secrets, and a program's values. The boundary
// purposes and the tenant's chain and credential are checked by rule only: a grant is a decision of policy, and policy needs
// the facts that chain seals, and the accounts that a credential holds, in order to decide (ADR 0006, "Data keys").
func needsGrant(purpose, tenant string) bool {
	return purpose == secretPurpose || purpose == programPurpose || tenant != "" && (purpose == "data" || purpose == "evidence")
}

// addressOf validates the address of a request and returns its tenant ("" for none) and the form the envelope is
// bound to.
func (s *Server) addressOf(a *typev2alpha1.Address) (string, envelope.Address, bool) {
	if a == nil || a.GetTenant() == store.NoTenant {
		return "", envelope.Address{}, false
	}
	text := a.GetTenant()
	if text == "" {
		text = envelope.NoTenant
	}
	if err := store.ValidateAddress(s.cfg.Boundary, text, a.GetKind(), a.GetId()); err != nil {
		return "", envelope.Address{}, false
	}
	return a.GetTenant(), envelope.Address{Boundary: s.cfg.Boundary, Tenant: text, Kind: a.GetKind(), ID: a.GetId()}, true
}

// keyFailure turns the error of a key lookup into the refusal of a call. forOpen: a key that is not there means
// the value cannot open, which is the one answer for every cause.
func (s *Server) keyFailure(ctx context.Context, caller, op, purpose string, of owner, err error, forOpen bool) error {
	var ce *connect.Error
	switch {
	case errors.As(err, &ce):
		return ce
	case errors.Is(err, envelope.ErrOpen), errors.Is(err, errNoKey) && forOpen:
		return s.refuseFor(ctx, caller, op, purpose, of, connect.CodePermissionDenied, reasonOpen, "")
	case errors.Is(err, errNotWrapped), errors.Is(err, errErased):
		return unavailable(reasonWrap)
	}
	slog.Error("data key failure", "op", op, "purpose", purpose, "err", err)
	return refusal.New(connect.CodeInternal, reasonWrap, "")
}

// Seal seals a value under the data key of the purpose (ADR 0006, "Seal and open"). Three checks, in order: the
// caller from the transport, the caller's rule from the registry, and the grant where D-5 requires one.
func (s *Server) Seal(ctx context.Context, req *connect.Request[keyv2alpha1.SealRequest]) (*connect.Response[keyv2alpha1.SealResponse], error) {
	m := req.Msg
	caller, err := s.callerOf(ctx, "seal")
	if err != nil {
		return nil, err
	}
	code, ok := sealable(m.GetPurpose())
	if !ok {
		return nil, s.refuse(ctx, caller, "seal", m.GetPurpose(), "", connect.CodeInvalidArgument, reasonPurpose, "purpose")
	}
	if !registry.KeyAllows(caller, scopeOf(m.GetPurpose(), m.GetAddress()), m.GetPurpose(), "seal") {
		return nil, s.refuse(ctx, caller, "seal", m.GetPurpose(), "", connect.CodePermissionDenied, reasonRule, "purpose")
	}
	tenant, addr, ok := s.addressOf(m.GetAddress())
	if !ok {
		return nil, s.refuse(ctx, caller, "seal", m.GetPurpose(), "", connect.CodeInvalidArgument, reasonAddress, "address")
	}
	if !tenantFits(m.GetPurpose(), tenant) {
		return nil, s.refuse(ctx, caller, "seal", m.GetPurpose(), "", connect.CodeInvalidArgument, reasonTenant, "address.tenant")
	}
	st := newGrantState(m.GetGrant())
	if !kindFits(m.GetPurpose(), addr.Kind) {
		return nil, s.refuse(ctx, caller, "seal", m.GetPurpose(), "", connect.CodeInvalidArgument, reasonAddress, "address.kind")
	}
	of, ok := ownerOf(m.GetPurpose(), tenant, addr)
	if !ok {
		return nil, s.refuse(ctx, caller, "seal", m.GetPurpose(), "", connect.CodeInvalidArgument, reasonAddress, "address.id")
	}
	if needsGrant(m.GetPurpose(), tenant) {
		if err := s.checkGrant(ctx, st, caller, "seal", m.GetPurpose(), of); err != nil {
			return nil, err
		}
	}
	// The first key of a tenant, a KV store or a program is made under a grant that names it: data, evidence, secret and program
	// passed one above, and the others (the chain) have it here, or the key is not made. Using a key that exists needs no grant for
	// them.
	create, err := s.mayMake(ctx, st, caller, "seal", of)
	if err != nil {
		return nil, s.keyFailure(ctx, caller, "seal", m.GetPurpose(), of, err, false)
	}
	var env []byte
	err = s.withNewest(ctx, of, m.GetPurpose(), create, func(generation uint32, key []byte) (e error) {
		env, e = envelope.Seal(key, code, generation, addr, m.GetPlaintext())
		return e
	})
	if errors.Is(err, errNoKey) && !create {
		return nil, s.refuseFor(ctx, caller, "seal", m.GetPurpose(), of, connect.CodePermissionDenied, reasonGrant, "grant")
	}
	if err != nil {
		return nil, s.keyFailure(ctx, caller, "seal", m.GetPurpose(), of, err, false)
	}
	return connect.NewResponse(&keyv2alpha1.SealResponse{Envelope: env}), nil
}

// sealTries is how many generations one Seal tries.
const sealTries = 4

// withNewest runs fn with the key that a Seal for the owner uses, and makes it when asked and when there is none: only the first key of
// an owner is made here, and a rotation makes the others. When the newest generation turns out to have been erased, or no wrap of it
// opens, the generation is chosen again: that costs an open and does not hold up the caller until the next pass. leastOf holds whatever
// is chosen.
func (s *Server) withNewest(ctx context.Context, of owner, purpose string, create bool, fn func(generation uint32, key []byte) error) error {
	var last uint32
	var lastFirst bool
	var failed error
	for range sealTries {
		generation, first, none, err := s.generationOf(ctx, of)
		if err != nil {
			return err
		}
		// The listing just made has no item of the purpose for this tenant, and the call may not make the key: looking for its
		// wraps would cost the store reads and find the same (REQ-KEYS-260). One that another node makes this moment is found by
		// the next call, because no number is remembered for a key that was not listed.
		if none && !create {
			return errNoKey
		}
		if generation == last && first == lastFirst {
			return failed // there is no other
		}
		ref := keyRef{tenant: of.tenant, purpose: purpose, generation: generation, store: of.store, program: of.program}
		use := func(key []byte) error {
			if err := s.lasting(ref); err != nil {
				return err
			}
			return fn(generation, key)
		}
		if create && first {
			failed = s.withKey(ctx, ref, true, use)
		} else {
			failed = s.withExistingKey(ctx, ref, use)
		}
		if failed == nil {
			s.cache.raise(of, generation)
			return nil
		}
		if !of.sealsAtNewest() {
			return failed
		}
		gone := errors.Is(failed, errErased) || !first && errors.Is(failed, errNoKey)
		if gone {
			s.cache.forgetNewest(of) // it was remembered or listed, and is not there any more
		} else if _, closed := s.shutAt.Load(ref); !closed {
			return failed
		}
		last, lastFirst = generation, first
	}
	return failed
}

// opening is one item of an Open that passed its checks.
type opening struct {
	ref  keyRef
	addr envelope.Address
	env  []byte
}

// Open opens a batch of envelopes, all or none, with the checks of Seal per item (the operation is "open"). The
// generation comes from the envelope, so an older generation still opens. Every failure to open is the one
// refusal permission_denied/open: it says nothing about which part failed.
func (s *Server) Open(ctx context.Context, req *connect.Request[keyv2alpha1.OpenRequest]) (*connect.Response[keyv2alpha1.OpenResponse], error) {
	m := req.Msg
	caller, err := s.callerOf(ctx, "open")
	if err != nil {
		return nil, err
	}
	if n := len(m.GetItems()); n == 0 || n > maxOpenItems {
		return nil, s.refuse(ctx, caller, "open", "", "", connect.CodeInvalidArgument, reasonItems, "items")
	}
	grant := newGrantState(m.GetGrant())
	jobs := make([]opening, 0, len(m.GetItems()))
	for _, it := range m.GetItems() {
		purpose := it.GetPurpose()
		code, ok := sealable(purpose)
		if !ok {
			return nil, s.refuse(ctx, caller, "open", purpose, "", connect.CodeInvalidArgument, reasonPurpose, "items.purpose")
		}
		if !registry.KeyAllows(caller, scopeOf(purpose, it.GetAddress()), purpose, "open") {
			return nil, s.refuse(ctx, caller, "open", purpose, "", connect.CodePermissionDenied, reasonRule, "items.purpose")
		}
		tenant, addr, ok := s.addressOf(it.GetAddress())
		if !ok {
			return nil, s.refuse(ctx, caller, "open", purpose, "", connect.CodeInvalidArgument, reasonAddress, "items.address")
		}
		if !tenantFits(purpose, tenant) {
			return nil, s.refuse(ctx, caller, "open", purpose, "", connect.CodeInvalidArgument, reasonTenant, "items.address.tenant")
		}
		if !kindFits(purpose, addr.Kind) {
			return nil, s.refuse(ctx, caller, "open", purpose, "", connect.CodeInvalidArgument, reasonAddress, "items.address.kind")
		}
		of, ok := ownerOf(purpose, tenant, addr)
		if !ok {
			return nil, s.refuse(ctx, caller, "open", purpose, "", connect.CodeInvalidArgument, reasonAddress, "items.address.id")
		}
		if needsGrant(purpose, tenant) {
			if err := s.checkGrant(ctx, grant, caller, "open", purpose, of); err != nil {
				return nil, err
			}
		}
		h, err := envelope.ParseHeader(it.GetEnvelope())
		if err != nil || h.Purpose != code {
			return nil, s.refuseFor(ctx, caller, "open", purpose, of, connect.CodePermissionDenied, reasonOpen, "")
		}
		jobs = append(jobs, opening{ref: keyRef{tenant: of.tenant, purpose: purpose, generation: h.Generation, store: of.store, program: of.program}, addr: addr, env: it.GetEnvelope()})
	}
	plaintexts := make([][]byte, 0, len(jobs))
	for _, j := range jobs {
		var pt []byte
		open := func(key []byte) error {
			var e error
			pt, e = envelope.Open(key, j.env, j.addr)
			return e
		}
		// An open makes no key. One that has passed the check of a grant (a tenant's data or evidence, a KV store's secrets, a program's values)
		// loads the key as any call does. Every other open (a tenant's chain and credential, and the boundary's cookie and
		// data) is checked by rule alone, may name a tenant that has no key, and uses withExistingKey: it does not wait for
		// the lock of the makers while it costs the store a Get and a List (the flood of REQ-KEYS-260), and a burst of cold
		// opens of one key is one call to the driver.
		var err error
		if needsGrant(j.ref.purpose, j.ref.tenant) {
			err = s.withKey(ctx, j.ref, false, open)
		} else {
			err = s.withExistingKey(ctx, j.ref, open)
		}
		if err != nil {
			for _, p := range plaintexts {
				clear(p)
			}
			return nil, s.keyFailure(ctx, caller, "open", j.ref.purpose, j.ref.owner(), err, true)
		}
		plaintexts = append(plaintexts, pt)
	}
	return connect.NewResponse(&keyv2alpha1.OpenResponse{Plaintexts: plaintexts}), nil
}
