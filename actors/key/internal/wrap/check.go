package wrap

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"
)

// checkPrefix starts what a check is made of. The keyed hash that key@ makes for others (Mac) starts with the length of a label of
// at most 1,024 octets, so no caller of it can ask for a check: 0xffff is no such length.
const checkPrefix = "\xff\xffsluis-data-key-check-v1"

// Item is what a check covers beside the context: where the item is and what it holds. The item of a data key itself has no
// Ephemeral and no Wrapped, and its context names no recipient.
type Item struct {
	ID        string
	Form      string
	Ephemeral []byte
	Wrapped   []byte
}

// Check is the field check of a DataKeyWrap: HMAC-SHA-384 under the data key over checkPrefix, and then the info of the context
// (Context), the id, the form and the two parts of the wrap, each after its length as u32. Only who holds the data key can make it, and
// it says nothing about the key.
func Check(dataKey []byte, c Context, it Item) ([]byte, error) {
	if len(dataKey) != DataKeyLen {
		return nil, errors.New("wrap: data key is not 32 bytes")
	}
	for _, s := range []string{c.Boundary, c.Tenant, c.Purpose, c.Recipient} {
		if len(s) > math.MaxUint16 {
			return nil, errors.New("wrap: a part of the context is too long")
		}
	}
	h := hmac.New(sha512.New384, dataKey)
	h.Write([]byte(checkPrefix))
	for _, part := range [][]byte{c.info(), []byte(it.ID), []byte(it.Form), it.Ephemeral, it.Wrapped} {
		if uint64(len(part)) > math.MaxUint32 {
			return nil, errors.New("wrap: a part of the item is too long")
		}
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(part)))) //nolint:gosec // bounded above
		h.Write(part)
	}
	return h.Sum(nil), nil
}

// Checks says whether check is the one of the item under the data key.
func Checks(dataKey []byte, c Context, it Item, check []byte) bool {
	want, err := Check(dataKey, c, it)
	return err == nil && hmac.Equal(want, check)
}
