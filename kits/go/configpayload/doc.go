// Package configpayload reads the plain payload of a configuration document in Go: the strict YAML profile
// (docs/reference/bootstrap-file.md, "Format"), the typing of its scalars, and the JSON Schema of a kind applied to it.
//
// No configuration document is signed. What makes a document trustworthy is its delivery path: who may write the
// source it is read from, and the workload identity that reads it. A reader that must not rely on store@ for what a
// document says (key@, which wraps data keys only to the recipients of the KeyPlan) reads the plain payload itself
// from a read-only path of its boundary's config source, and decodes it with this package. The package takes no
// signature, no publisher key and no sequence number: a document that is a signed one is refused as not plain
// (IsSigned).
//
// The kit stops at the strict profile and the schema. What the payload means belongs to the caller.
package configpayload
