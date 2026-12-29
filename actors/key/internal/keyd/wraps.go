package keyd

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/store"
)

// errTaken is a CREATE that found the address in use: another key@ made the key first.
var errTaken = errors.New("wrap: address taken")

// The declared indexes of DataKeyWrap (kinds.yaml). Their values are computed here, by the writer.
const (
	indexByPurpose   = "by_purpose"
	indexByRecipient = "by_recipient"
)

// wrapID is <purpose>/<generation>/<recipient>, secret/<store>/<generation>/<recipient> for the key of a KV store, and
// program/<program>.<key>/<generation>/<recipient> for a key of a program (ADR 0006, "DataKeyWrap"; ADR 0093). The tenant of the ref is not in it: it is a part of the address.
func wrapID(ref keyRef, recipient string) string {
	return keyName(ref) + "/" + strconv.FormatUint(uint64(ref.generation), 10) + "/" + recipient
}

// keyName is the purpose of a data key, and for the key of a KV store or of a program the purpose and the name of the store or
// of the key: what a wrap id starts with. What the wrap is bound to is wrapContext. No purpose holds a slash, so the two forms never meet.
func keyName(ref keyRef) string {
	if scope := ref.owner().scope(); scope != "" {
		return ref.purpose + "/" + scope
	}
	return ref.purpose
}

// parseWrapID splits a wrap id into the key it is a wrap of and its recipient. The ref has no tenant. The purpose `secret` has
// a store in its id, the purpose `program` the name of a key, and no other purpose has either.
func parseWrapID(id string) (ref keyRef, recipient string, ok bool) {
	parts := strings.Split(id, "/")
	if parts[0] == secretPurpose || parts[0] == programPurpose {
		if len(parts) != 4 {
			return keyRef{}, "", false
		}
		of, ok := scopedOwner(parts[0], parts[1])
		if !ok {
			return keyRef{}, "", false
		}
		ref.store, ref.program = of.store, of.program
		parts = append(parts[:1], parts[2:]...)
	}
	if len(parts) != 3 {
		return keyRef{}, "", false
	}
	g, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return keyRef{}, "", false
	}
	ref.purpose, ref.generation = parts[0], uint32(g)
	return ref, parts[2], true
}

// validTenant reports whether t is a tenant id: one address part, and never "-" (store-api.md, "Address
// encoding": a tenant id is never "-").
func validTenant(t string) bool {
	return t != "" && t != store.NoTenant && store.ValidateAddress("b", t, "k", "i") == nil
}

// wrapMessage is the value of a DataKeyWrap item.
type wrapMessage = *keyv2alpha1.DataKeyWrap

// wrapItem is a DataKeyWrap with its id, and the version it was read at (0 for one that is not stored yet).
type wrapItem struct {
	ID      string
	Wrap    wrapMessage
	Version uint64
}

// newWrap is the item of a wrap as the store takes it, with the entries of the declared indexes.
func newWrap(tenant string, it wrapItem) store.NewItem[wrapMessage] {
	return store.NewItem[wrapMessage]{
		Tenant: tenant, ID: it.ID, Value: it.Wrap,
		Indexes: []store.Index{
			{Name: indexByPurpose, Value: []byte(it.Wrap.GetPurpose())},
			{Name: indexByRecipient, Value: []byte(it.Wrap.GetRecipient())},
		},
	}
}

// getWrap reads one wrap of a tenant ("" for the boundary's own purposes); found is false when there is none.
func (s *Server) getWrap(ctx context.Context, tenant, id string) (*keyv2alpha1.DataKeyWrap, bool, error) {
	it, err := s.wraps.Get(ctx, tenant, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	return it.Value, true, nil
}

// listWraps returns the wraps of a tenant ("" for the boundary's own purposes), of one purpose when purpose is
// set (by the declared index by_purpose), over every page.
func (s *Server) listWraps(ctx context.Context, tenant, purpose string, more ...store.ListOption) ([]wrapItem, error) {
	var out []wrapItem
	token := ""
	for {
		opts := append([]store.ListOption{store.PageSize(200), store.PageToken(token)}, more...)
		if purpose != "" {
			opts = append(opts, store.ByIndex(indexByPurpose, []byte(purpose)))
		}
		items, next, err := s.wraps.List(ctx, tenant, opts...)
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if it.Tenant == tenant { // only items of exactly this tenant count
				out = append(out, wrapItem{ID: it.ID, Wrap: it.Value, Version: it.Version})
			}
		}
		if next == "" {
			return out, nil
		}
		token = next
	}
}

// createWraps writes the wraps in one batch of CREATEs, all or none, with no grant: key@'s own writes of
// DataKeyWrap carry none (0005, "Rules"). A taken address is errTaken.
func (s *Server) createWraps(ctx context.Context, tenant string, items []wrapItem) error {
	batch := make([]store.NewItem[wrapMessage], 0, len(items))
	for _, it := range items {
		batch = append(batch, newWrap(tenant, it))
	}
	_, err := s.wraps.CreateAll(ctx, batch)
	switch {
	case errors.Is(err, store.ErrExists):
		return errTaken
	case err != nil:
		return fmt.Errorf("create wraps: %w", err)
	}
	return nil
}
