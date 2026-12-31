package keyd

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"sluis.id/actors/key/internal/wrap"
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

// keyItemForm is the form of the item that stands for a data key itself. It holds no key. It says that the key was made, and its check
// says which key it is.
const keyItemForm = "sluis-data-key-v1"

// undecodableForm is the form that an item gets here whose value is no DataKeyWrap. No item is written with it.
const undecodableForm = "undecodable"

// keyItemID is <purpose>/<generation>, secret/<store>/<generation> for the key of a KV store, and
// program/<program>.<key>/<generation> for a key of a program (ADR 0006, "DataKeyWrap"; ADR 0093): the id of the item of the
// key itself, and what the ids of its wraps start with. The tenant of the ref is not in it: it is a part of the address.
func keyItemID(ref keyRef) string {
	return keyName(ref) + "/" + strconv.FormatUint(uint64(ref.generation), 10)
}

// wrapID is <key>/<recipient>/<maker>: the labels of the pair that may open the wrap and of the one that made it. So each node
// writes at addresses of its own, and no wrap stands in the way of one by another maker.
func wrapID(ref keyRef, recipient, maker string) string {
	return keyItemID(ref) + "/" + recipient + "/" + maker
}

// keyName is the purpose of a data key, and for the key of a KV store or of a program the purpose and the name of the store or
// of the key: what a wrap id starts with. What the wrap is bound to is wrapContext. No purpose holds a slash, so the two forms never meet.
func keyName(ref keyRef) string {
	if scope := ref.owner().scope(); scope != "" {
		return ref.purpose + "/" + scope
	}
	return ref.purpose
}

// ends are the two pairs of a wrap, as its id names them. The item of the data key itself has neither. An id with a recipient
// and no maker is one of an older release.
type ends struct{ recipient, maker string }

// parseWrapID splits the id of a wrap, or of the item of a data key, into the key and the ends. The ref has no tenant. The purpose
// `secret` has a store in its id, the purpose `program` the name of a key, and no other purpose has either. An id has one spelling.
func parseWrapID(id string) (ref keyRef, of ends, ok bool) {
	parts := strings.Split(id, "/")
	if parts[0] == secretPurpose || parts[0] == programPurpose {
		if len(parts) < 3 {
			return keyRef{}, ends{}, false
		}
		of, ok := scopedOwner(parts[0], parts[1])
		if !ok {
			return keyRef{}, ends{}, false
		}
		ref.store, ref.program = of.store, of.program
		parts = append(parts[:1], parts[2:]...)
	}
	if len(parts) < 2 || len(parts) > 4 || slices.Contains(parts, "") {
		return keyRef{}, ends{}, false
	}
	g, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil || g == 0 || strconv.FormatUint(g, 10) != parts[1] { // a first key is generation 1
		return keyRef{}, ends{}, false
	}
	ref.purpose, ref.generation = parts[0], uint32(g)
	if len(parts) > 2 {
		of.recipient = parts[2]
	}
	if len(parts) > 3 {
		of.maker = parts[3]
	}
	return ref, of, true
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
	// Expires says that the store will drop the item at some time. key@ writes none like that.
	Expires bool
}

// keyItem is the item of a new data key itself, with the time of its making, which a retirement waits from (retire.go). A node whose
// clock is not synchronised writes no time: a wrong one would be believed.
func (s *Server) keyItem(ref keyRef, dataKey []byte) (wrapItem, error) {
	it := wrapItem{ID: keyItemID(ref), Wrap: &keyv2alpha1.DataKeyWrap{Purpose: ref.purpose, Generation: ref.generation, Form: keyItemForm}}
	if s.clockSynced() {
		it.Wrap.MadeAt = timestamppb.New(s.now())
	}
	return it, s.setCheck(ref, dataKey, it)
}

// checkedItem is what the check of an item covers, beside the context.
func checkedItem(it wrapItem) wrap.Item {
	return wrap.Item{ID: it.ID, Form: it.Wrap.GetForm(), Ephemeral: it.Wrap.GetEphemeralPublic(), Wrapped: it.Wrap.GetWrappedKey()}
}

// setCheck gives a new item its check under the data key.
func (s *Server) setCheck(ref keyRef, dataKey []byte, it wrapItem) (err error) {
	it.Wrap.Check, err = wrap.Check(dataKey, s.wrapContext(ref, it.Wrap.GetRecipient()), checkedItem(it))
	return err
}

// checks says whether a holder of the data key wrote the item as it is and at its address. Of the item of a key it says that this is
// the key.
func (s *Server) checks(ref keyRef, dataKey []byte, it wrapItem) bool {
	return it.Wrap != nil && wrap.Checks(dataKey, s.wrapContext(ref, it.Wrap.GetRecipient()), checkedItem(it), it.Wrap.GetCheck())
}

// genuine is k without the wraps that are not as a holder of the data key wrote them, or that the store will drop. The wraps that
// others made for this node stay: they are deleted anyway once it has its own.
func (s *Server) genuine(ref keyRef, dataKey []byte, k *keyItems) *keyItems {
	out := &keyItems{key: k.key, wraps: map[string]map[string]wrapItem{}}
	for recipient, by := range k.wraps {
		out.wraps[recipient] = maps.Clone(by)
		maps.DeleteFunc(out.wraps[recipient], func(maker string, it wrapItem) bool {
			return (recipient != s.pairLabel || maker == s.pairLabel) && (it.Expires || !s.checks(ref, dataKey, it))
		})
	}
	return out
}

// digest is of what the items of a data key hold, so that a pass knows those that it has checked. Their versions are not in it: a write
// that is guarded by an item gives it a new one.
func (k *keyItems) digest() [sha256.Size]byte {
	h := sha256.New()
	for _, it := range append([]wrapItem{k.key}, k.all()...) {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(it.Wrap)
		if err != nil {
			b = nil
		}
		for _, part := range [][]byte{[]byte(it.ID), strconv.AppendBool(nil, it.Expires), b} {
			h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
			h.Write(part)
		}
	}
	return [sha256.Size]byte(h.Sum(nil))
}

// newWrap is the item of a wrap, or of a data key itself, as the store takes it, with its entries of the declared indexes: the item
// of a key has no recipient.
func newWrap(tenant string, it wrapItem) store.NewItem[wrapMessage] {
	ref, of, _ := parseWrapID(it.ID) // not from the value: that of an item which guards a write is as it was read
	out := store.NewItem[wrapMessage]{
		Tenant: tenant, ID: it.ID, Value: it.Wrap,
		Indexes: []store.Index{{Name: indexByPurpose, Value: []byte(ref.purpose)}},
	}
	if of.recipient != "" {
		out.Indexes = append(out.Indexes, store.Index{Name: indexByRecipient, Value: []byte(of.recipient)})
	}
	return out
}

// keptWrap is an item that a write depends on: it holds only while the item is still there at the version that was read.
func keptWrap(tenant string, it wrapItem) store.Kept[wrapMessage] {
	return store.Kept[wrapMessage]{Item: newWrap(tenant, it), Version: it.Version}
}

// keyItems is what the store has of one data key.
type keyItems struct {
	key   wrapItem                       // the item of the key itself; Wrap is nil when there is none
	wraps map[string]map[string]wrapItem // the wraps, by recipient and maker
}

func (k *keyItems) made() bool { return k != nil && k.key.Wrap != nil }

// rightKey is the item of the data key as key@ writes it, and whether it is so already. Its check does not cover the fields that say
// again what the address says, so they are held to that: a restore reads them, and refuses a key whose item differs.
func (k *keyItems) rightKey(ref keyRef) (wrapItem, bool) {
	w := k.key.Wrap
	as := &keyv2alpha1.DataKeyWrap{
		Purpose: ref.purpose, Generation: ref.generation, Form: w.GetForm(), EphemeralPublic: w.GetEphemeralPublic(), WrappedKey: w.GetWrappedKey(),
		Recipient: w.GetRecipient(), Check: w.GetCheck(), MadeAt: w.GetMadeAt(), // no address says when the key was made: it stays
	}
	right := k.key
	right.Wrap = as
	return right, !k.key.Expires && proto.Equal(as, w)
}

// of is the wrap for the recipient by the maker, when it is of the one form that key@ makes and fits its address. Whether it opens
// is not known.
func (k *keyItems) of(ref keyRef, recipient, maker string) (wrapItem, bool) {
	if k == nil {
		return wrapItem{}, false
	}
	it, ok := k.wraps[recipient][maker]
	return it, ok && it.forPair() && it.fits(ref, ends{recipient, maker})
}

// all is every wrap of the key, sorted by id.
func (k *keyItems) all() []wrapItem {
	if k == nil {
		return nil
	}
	var out []wrapItem
	for _, by := range k.wraps {
		for _, it := range by {
			out = append(out, it)
		}
	}
	slices.SortFunc(out, func(a, b wrapItem) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// with is k with wraps that were just created.
func (k *keyItems) with(made []wrapItem) *keyItems {
	out := k.without(nil)
	for _, it := range made {
		to, by := it.Wrap.GetRecipient(), it.Wrap.GetMaker()
		if out.wraps[to] == nil {
			out.wraps[to] = map[string]wrapItem{}
		}
		out.wraps[to][by] = it
	}
	return out
}

// without is k without some of its wraps.
func (k *keyItems) without(gone []wrapItem) *keyItems {
	out := &keyItems{key: k.key, wraps: map[string]map[string]wrapItem{}}
	for to, by := range k.wraps {
		out.wraps[to] = maps.Clone(by)
		maps.DeleteFunc(out.wraps[to], func(_ string, it wrapItem) bool {
			return slices.ContainsFunc(gone, func(g wrapItem) bool { return g.ID == it.ID })
		})
	}
	return out
}

// wrapsByKey groups the items of a tenant by data key.
func wrapsByKey(tenant string, all []wrapItem) map[keyRef]*keyItems {
	have := map[keyRef]*keyItems{}
	for _, it := range all {
		ref, of, ok := parseWrapID(it.ID)
		if !ok {
			continue
		}
		ref.tenant = tenant
		k := have[ref]
		if k == nil {
			k = &keyItems{wraps: map[string]map[string]wrapItem{}}
			have[ref] = k
		}
		if of == (ends{}) {
			k.key = it
			continue
		}
		if k.wraps[of.recipient] == nil {
			k.wraps[of.recipient] = map[string]wrapItem{}
		}
		k.wraps[of.recipient][of.maker] = it
	}
	return have
}

// getWrap reads one wrap of a tenant ("" for the boundary's own purposes); found is false when there is none.
func (s *Server) getWrap(ctx context.Context, tenant, id string) (wrapItem, bool, error) {
	it, err := s.wraps.Get(ctx, tenant, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return wrapItem{}, false, nil
	case err != nil:
		return wrapItem{}, false, err
	}
	return wrapItem{ID: it.ID, Wrap: it.Value, Version: it.Version, Expires: !it.ExpiresAt.IsZero()}, true, nil
}

// listWraps returns the wraps of a tenant ("" for the boundary's own purposes), of one purpose when purpose is set, over every
// page. It does not ask by an index: an item counts by its address, with or without its index rows. The error of a page that fails
// names the tenant and the page, by the name of the item that it comes after.
func (s *Server) listWraps(ctx context.Context, tenant, purpose string, more ...store.ListOption) ([]wrapItem, error) {
	var out []wrapItem
	token, last := "", ""
	for {
		opts := append([]store.ListOption{store.PageSize(200), store.PageToken(token)}, more...)
		items, next, err := s.wraps.List(ctx, tenant, opts...)
		if err != nil {
			page := "the first page"
			if last != "" {
				page = fmt.Sprintf("the page after the item %q", last)
			}
			of := "of the boundary"
			if tenant != "" {
				of = fmt.Sprintf("of the tenant %q", tenant)
			}
			return nil, fmt.Errorf("list the data key wraps %s, %s: %w", of, page, err)
		}
		if len(items) > 0 {
			last = items[len(items)-1].ID
		}
		for _, it := range items {
			if it.Tenant == tenant && (purpose == "" || strings.HasPrefix(it.ID, purpose+"/")) { // only items of exactly this tenant count
				out = append(out, wrapItem{ID: it.ID, Wrap: it.Value, Version: it.Version, Expires: !it.ExpiresAt.IsZero()})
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
