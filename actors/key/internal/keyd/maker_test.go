//go:build sluis_test

package keyd

// What the tests need to read the wraps of the store: who made one, and which item is none.

import (
	"context"
	"fmt"
	"sync"

	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

// makersSeen is the public pair of every node of the tests, by label.
var makersSeen sync.Map

func knownMakers(pairs ...*wrap.PairPublic) {
	for _, p := range pairs {
		makersSeen.Store(p.Label(), p)
	}
}

// openStored opens a wrap of the store as the holder of a pair would, with the maker that the wrap names.
func openStored(c wrap.Context, p *wrap.PairPrivate, w *keyv2alpha1.DataKeyWrap) ([]byte, error) {
	maker, ok := makersSeen.Load(w.GetMaker())
	if !ok {
		return nil, fmt.Errorf("no node has the label %q", w.GetMaker())
	}
	return wrap.OpenPair(context.Background(), c, p, maker.(*wrap.PairPublic), w.GetEphemeralPublic(), w.GetWrappedKey())
}

// isWrap says whether an item of the store is a wrap, and not the item of a data key itself or of another kind.
func isWrap(it *storev2alpha1.Item) bool {
	if it.GetAddress().GetKind() != "data-key-wrap" {
		return false
	}
	_, of, ok := parseWrapID(it.GetAddress().GetId())
	return !ok || of != (ends{})
}

// storedID is the address of a wrap by what it says itself: one with no maker is of an older release.
func storedID(ref keyRef, w *keyv2alpha1.DataKeyWrap) string {
	if w.GetForm() == keyItemForm {
		return keyItemID(ref)
	}
	if w.GetMaker() == "" {
		return keyItemID(ref) + "/" + w.GetRecipient()
	}
	return wrapID(ref, w.GetRecipient(), w.GetMaker())
}
