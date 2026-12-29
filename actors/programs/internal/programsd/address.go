package programsd

import (
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"regexp"
	"strings"
)

// The address of a value at key@ (ADR 0110; docs/concepts/keys.md, "Keys for other programs"): the kind `program-key`, no
// tenant, and the id <program>.<key>.<h>. h is a hash of the address that the program gave. key@ binds the envelope to the id, so
// a change of the form below would leave every value that a program holds unreadable. kits/conformance/program/address-vectors.json
// holds it, and was made by another implementation.

const (
	// purposeProgram is the one purpose of the contract that is served here, and the purpose of the data key at key@.
	purposeProgram = "program"
	// kindProgram is the kind of the address at key@.
	kindProgram = "program-key"

	// addressPrefix is what the hashed text begins with: it names the form and its version, and ends in a zero octet.
	addressPrefix = "sluis-program-address-v1\x00"

	maxParts    = 16
	maxPartSize = 1024
	maxItems    = 64
)

// nameForm is the form of the name of a program and of its key: that of a KV store, 1 to 32 of a-z, 0-9, '-' and '_', and not
// '-' alone.
var nameForm = regexp.MustCompile(`^([a-z0-9_][a-z0-9_-]{0,31}|-[a-z0-9_-]{1,31})$`)

// base32Lower is base32 (RFC 4648) in lower case, without padding.
var base32Lower = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// splitScope reads a scope, <program>.<key>. A name holds no dot, so there is one way to read it.
func splitScope(scope string) (program, key string, ok bool) {
	program, key, ok = strings.Cut(scope, ".")
	return program, key, ok && nameForm.MatchString(program) && nameForm.MatchString(key)
}

// addressOK says whether the parts are an address of the contract.
func addressOK(parts []string) bool {
	if len(parts) < 1 || len(parts) > maxParts {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > maxPartSize {
			return false
		}
	}
	return true
}

// addressHash is h: the 77 characters of the base32 of SHA-384 over the prefix, the number of parts, and each part with its
// length in front. The number and the lengths are big-endian and four octets each, so no two addresses give one text.
func addressHash(parts []string) string {
	n := func(i int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(i)) } //nolint:gosec // G115: addressOK bounds both
	h := sha512.New384()
	h.Write([]byte(addressPrefix))
	h.Write(n(len(parts)))
	for _, p := range parts {
		h.Write(n(len(p)))
		h.Write([]byte(p))
	}
	return base32Lower.EncodeToString(h.Sum(nil))
}

// addressID is the id of the address at key@.
func addressID(scope string, parts []string) string { return scope + "." + addressHash(parts) }
