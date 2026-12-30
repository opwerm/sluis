// Package wrap wraps a data key for a recipient and opens it (ADR 0006, "DataKeyWrap"; ADR 0101). A recipient is a pair of
// an ML-KEM-1024 key and a P-384 key, and the form of the wrap is atoom's (SealPair and OpenPair).
//
// Making a wrap needs the two public halves of the recipient and the maker's P-384 key, which stays in the key store and is
// asked for one key agreement. Opening one needs both private halves of the recipient, whose P-384 one is asked for two, and the
// maker's public halves. The maker is not in what a wrap is bound to here: the form binds both pairs itself.
package wrap

import (
	"encoding/binary"
)

const (
	infoPrefix = "sluis-wrap-v1"
	// DataKeyLen is the length of a data key.
	DataKeyLen = 32
)

// Context is what a wrap is bound to. It is the info of the key derivation, so a wrap cannot be opened as
// another key, in another boundary or tenant, or by another recipient.
type Context struct {
	Boundary   string
	Tenant     string // "-" for a boundary purpose; the KV store for the key of one
	Purpose    string
	Generation uint32
	Recipient  string
}

func appendString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s))) //nolint:gosec // pairBinding refuses a part that is longer
	return append(b, s...)
}

// info is "sluis-wrap-v1" | u16 len | boundary | u16 len | tenant | u16 len | purpose | u32 generation |
// u16 len | recipient.
func (c Context) info() []byte {
	b := []byte(infoPrefix)
	b = appendString(b, c.Boundary)
	b = appendString(b, c.Tenant)
	b = appendString(b, c.Purpose)
	b = binary.BigEndian.AppendUint32(b, c.Generation)
	return appendString(b, c.Recipient)
}
