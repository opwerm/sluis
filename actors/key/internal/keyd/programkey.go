package keyd

import (
	"regexp"
	"strings"

	"sluis.id/actors/key/internal/envelope"
)

// The keys that sluis keeps for programs outside it (ADR 0093). Such a key belongs to one program and has a name of its own,
// <program>.<key>. It is a data key of the purpose `program` and belongs to no tenant, and key@ treats it as it treats the key of
// a KV store (kvstore.go): the name is no field of a request, key@ reads it from the id of the address, so the name that the
// grant is checked for, the key that is used and the address the value is bound to are one and the same text. sluis stores
// nothing that such a key seals.

const (
	// programPurpose is the purpose of a key of a program.
	programPurpose = "program"
	// programKind is the segment of the addresses that it seals at. No kind of the store has it.
	programKind = "program-key"
	// maxGrantProgramKeys is the most keys of programs one grant names (type.proto, Grant): an Open takes as many items.
	maxGrantProgramKeys = 64
)

// programHashRE is the hash of the address that the program gave: the 48 octets of a SHA-384 as base32 in lower case, with no
// padding.
var programHashRE = regexp.MustCompile(`^[a-z2-7]{77}$`)

// validProgramKey says whether the text is the name of a key of a program, <program>.<key>. Each part has the form of the name of
// a KV store, which holds no dot, so the name says in one way only where the program ends.
func validProgramKey(name string) bool {
	program, key, ok := strings.Cut(name, ".")
	return ok && validStore(program) && validStore(key)
}

// programKeysOK says whether a grant may name these keys: at most maxGrantProgramKeys names, each once. There is no name for every
// key, or for every key of a program.
func programKeysOK(names []string) bool {
	return namesOK(names, maxGrantProgramKeys, validProgramKey)
}

// programOwnerOf is the key that the address of a program's value names. It is false for an id that is not <program>.<key>.<h>.
func programOwnerOf(a envelope.Address) (owner, bool) {
	i := strings.LastIndexByte(a.ID, '.')
	if a.Kind != programKind || i < 0 || !programHashRE.MatchString(a.ID[i+1:]) {
		return owner{}, false
	}
	return scopedOwner(programPurpose, a.ID[:i])
}
