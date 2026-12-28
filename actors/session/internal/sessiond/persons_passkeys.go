package sessiond

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	"sluis.id/kits/go/store"
)

// The passkeys of a person, in the persons service (ADR 0106): an operator, or root on the node, lists them and removes one.
// A passkey is a credential that sluis checks itself, so a stolen account keeps it when the identity provider has given the
// person a new password.
//
// A passkey is named by the id of its item. The credential id, the public key and the user handle are in no answer, error or
// record.
//
// The removal is recorded first, and is not made without the record: a restore reads the record and leaves the passkey out.
// Then the item is deleted at the version that was read. A sign-in at the same moment moves that version, so the item is
// read again; and a sign-in cannot write a deleted passkey back, because it writes the version that it read (touchPasskey).

const (
	// passkeyIDChars is the length of the id of a passkey: 256 bits in base32 (passkeyID).
	passkeyIDChars = 52
	// minPasskeyPrefix is the shortest beginning of an id that names a passkey.
	minPasskeyPrefix = 8
	// removeTries is how often a removal is tried when sign-ins with the passkey move the item under it.
	removeTries = 5
)

// validPasskeyPrefix says whether p can be the beginning of the id of a passkey, or all of it.
func validPasskeyPrefix(p string) bool {
	return len(p) >= minPasskeyPrefix && len(p) <= passkeyIDChars &&
		strings.IndexFunc(p, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '2' || r > '7') }) < 0
}

// modelOf is the AAGUID of an authenticator as a UUID, empty when it names none.
func modelOf(aaguid []byte) string {
	if len(aaguid) != 16 || !slices.ContainsFunc(aaguid, func(b byte) bool { return b != 0 }) {
		return ""
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", aaguid[:4], aaguid[4:6], aaguid[6:8], aaguid[8:10], aaguid[10:])
}

// ListPasskeys says which passkeys a person has. The record is made before the answer.
func (s *Service) ListPasskeys(ctx context.Context, req *connect.Request[personsv2alpha1.ListPasskeysRequest]) (*connect.Response[personsv2alpha1.ListPasskeysResponse], error) {
	return s.listPasskeys(ctx, req.Msg, s.asOperator(req.Header()))
}

// listPasskeys is ListPasskeys for a caller that enter lets in.
func (s *Service) listPasskeys(ctx context.Context, r *personsv2alpha1.ListPasskeysRequest, enter letIn) (*connect.Response[personsv2alpha1.ListPasskeysResponse], error) {
	c, err := enter(ctx, r.GetPerson(), operatorAsk{action: actionPersonPasskeys, verbs: []string{"list"}, ops: []string{"open"}})
	if err != nil {
		return nil, err
	}
	subject, err := s.otherPerson(ctx, c)
	if err != nil {
		return nil, err
	}
	list, err := s.passkeysOf(ctx, c.tenant, subject)
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(list, func(a, b stored) int {
		return cmp.Or(a.rec.GetCreatedAt().AsTime().Compare(b.rec.GetCreatedAt().AsTime()), strings.Compare(a.id, b.id))
	})
	res := &personsv2alpha1.ListPasskeysResponse{}
	for _, p := range list {
		res.Passkeys = append(res.Passkeys, &personsv2alpha1.Passkey{
			Id: p.id, AddedAt: p.rec.GetCreatedAt(), LastUsedAt: p.rec.GetLastUsedAt(), Class: p.rec.GetClass(), Model: modelOf(p.rec.GetAaguid()),
		})
	}
	c.facts["listed"] = int64(len(list))
	if err := s.record(ctx, audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), sluis: c.facts}); err != nil {
		return nil, err
	}
	out := connect.NewResponse(res)
	out.Header().Set("Cache-Control", "no-store")
	return out, nil
}

// RemovePasskey removes one passkey of another person. Their sign-ins do not end here: that is another right (session.end),
// and the caller asks for it.
func (s *Service) RemovePasskey(ctx context.Context, req *connect.Request[personsv2alpha1.RemovePasskeyRequest]) (*connect.Response[personsv2alpha1.RemovePasskeyResponse], error) {
	return s.removePasskey(ctx, req.Msg, s.asOperator(req.Header()))
}

// removePasskey is RemovePasskey for a caller that enter lets in.
func (s *Service) removePasskey(ctx context.Context, r *personsv2alpha1.RemovePasskeyRequest, enter letIn) (*connect.Response[personsv2alpha1.RemovePasskeyResponse], error) {
	c, err := enter(ctx, r.GetPerson(),
		operatorAsk{action: actionPersonPasskeyRemove, verbs: []string{"list", "delete"}, ops: []string{"open"}})
	if err != nil {
		return nil, err
	}
	if !validPasskeyPrefix(r.GetPasskey()) {
		return nil, s.refused(ctx, c, connect.CodeInvalidArgument, "passkey", reasonRequest)
	}
	// Whoever has an operator's token could remove the operator's own passkeys and keep the one they added. Both ways of being
	// oneself are looked at, as in hold. Root on a node is no person.
	if slices.Contains(c.ask.accounts, c.account) {
		return nil, s.self(ctx, c)
	}
	subject, err := s.otherPerson(ctx, c)
	if err != nil {
		return nil, err
	}
	if subject == c.operator {
		return nil, s.self(ctx, c)
	}
	list, err := s.passkeysOf(ctx, c.tenant, subject)
	if err != nil {
		return nil, err
	}
	var fits []stored
	for _, p := range list {
		if strings.HasPrefix(p.id, r.GetPasskey()) {
			fits = append(fits, p)
		}
	}
	switch len(fits) {
	case 0:
		return nil, s.refused(ctx, c, connect.CodeNotFound, "passkey", reasonPasskeyUnknown)
	case 1:
	default:
		return nil, s.refused(ctx, c, connect.CodeAborted, "passkey", reasonPasskeyFits)
	}
	c.facts["passkey"] = fits[0].id
	if err := s.record(ctx, audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), sluis: c.facts}); err != nil {
		return nil, err
	}
	res := &personsv2alpha1.RemovePasskeyResponse{Passkey: fits[0].id, Left: uint32(len(list) - 1)} //nolint:gosec // a listing has at most passkeyPage items
	if !s.deletePasskey(ctx, c, subject, fits[0]) {
		// The record says that the passkey is removed, so a second one says that it is not yet.
		_ = s.refused(ctx, c, connect.CodeUnavailable, "store", reasonIncomplete)
		res.Incomplete = true
	}
	out := connect.NewResponse(res)
	out.Header().Set("Cache-Control", "no-store")
	return out, nil
}

// deletePasskey deletes a passkey of subject at the version that was read, and reads it again when it moved. It says whether
// the passkey is gone. A failure is logged where it happens.
func (s *Service) deletePasskey(ctx context.Context, c *operatorCall, subject string, p stored) bool {
	for range removeTries {
		v, err := s.operatorGrant(c)(ctx)
		if err != nil {
			return false
		}
		err = s.sealed.removeSealed(ctx, passkeyKind, c.tenant, p.id, p.version, v.grant)
		if err == nil {
			return true
		}
		if !errors.Is(err, store.ErrVersion) {
			_ = unavailable("store", err)
			return false
		}
		list, err := s.passkeysOf(ctx, c.tenant, subject)
		if err != nil {
			return false
		}
		i := slices.IndexFunc(list, func(q stored) bool { return q.id == p.id })
		if i < 0 {
			return true // another removal was first
		}
		p = list[i]
	}
	return false
}
