package configpayload

import (
	"bytes"
	"encoding/json"
	"errors"
)

// MaxDocument is the largest configuration document the kit reads: 3 MiB, as a document of the config source is bounded
// (store@ refuses to hold a larger one, and the typed call of kits/go/store reads no more), so that a source or a store@
// that is the adversary cannot make a reader buffer without bound.
const MaxDocument = 3 << 20

// ErrSigned is the refusal of a document that is a signed one. No configuration is signed: a document of the source is its
// plain payload, and one that carries a signature is not one a reader takes.
var ErrSigned = errors.New("the document is signed, not plain: no configuration is signed")

// IsSigned reports whether the bytes are a signed document in the general JSON serialisation of a JWS (RFC 7515, section
// 7.2.1): a JSON object with a `payload` and a `signatures` member. It is a judgement of the shape and never of a
// signature, so it reads nothing of the document's value. A plain payload of any kind of the registry is a mapping from
// item id to item (or a kind's own text) and has no member of that name at its top.
func IsSigned(doc []byte) bool {
	t := bytes.TrimSpace(bytes.TrimPrefix(doc, []byte(byteOrderMark)))
	if len(t) == 0 || t[0] != '{' {
		return false
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(t, &top); err != nil {
		return false
	}
	_, hasPayload := top["payload"]
	_, hasSignatures := top["signatures"]
	return hasPayload && hasSignatures
}

// RefuseSigned returns ErrSigned for a signed document and nil for any other: the check that comes before a document of
// the source is read.
func RefuseSigned(doc []byte) error {
	if IsSigned(doc) {
		return ErrSigned
	}
	return nil
}
