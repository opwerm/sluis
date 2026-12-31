// Package sealheader reads the clear header of a sealed value (docs/reference/store-api.md, "The sealed envelope"), for an
// actor that has to know under which generation of its data key a stored value is. It authenticates nothing and opens
// nothing: key@ does both.
//
//	envelope = version (1 byte, 0x01) | purpose (1 byte) | generation (4 bytes, big-endian)
//	         | nonce (12 bytes) | ciphertext | tag (16 bytes)
package sealheader

import "encoding/binary"

// The purpose bytes of the two keys that seal the records of people.
const (
	Data       byte = 0x01
	Credential byte = 0x06
)

const (
	version = 0x01
	// minLen is the header, the nonce, an empty ciphertext and the tag.
	minLen = 6 + 12 + 16
)

// Generation is the generation of the data key that envelope is sealed under, and false for bytes that are not an envelope of
// the purpose or that name generation 0, which no key has.
func Generation(envelope []byte, purpose byte) (uint32, bool) {
	if len(envelope) < minLen || envelope[0] != version || envelope[1] != purpose {
		return 0, false
	}
	g := binary.BigEndian.Uint32(envelope[2:6])
	return g, g != 0
}
