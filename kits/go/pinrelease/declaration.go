package pinrelease

import (
	"fmt"
	"regexp"
	"slices"

	"go.yaml.in/yaml/v3"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/configpayload"
)

// The key revocation declaration of the config source (ADR 0041) is read by key@, which acts on it, and by the card
// driver, which releases no PIN with a key that it names. Both read it with this one reader.

// DeclarationFile is the file of the declaration in the config directory.
const DeclarationFile = "key-revocation-declaration.jws"

// maxDeclaredKids bounds the keys of one declaration, and its recipients.
const maxDeclaredKids = 64

// ReasonCodes is the closed list of the reasons of a revocation (ADR 0041; the KeyRevocation message).
var ReasonCodes = []string{"compromise", "suspicion", "lost-board", "drill"}

// KidPattern is an RFC 7638 thumbprint of SHA-256: 43 characters of base64url without padding.
var KidPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// partMax is the longest address part (store-api.md, "Address encoding").
const partMax = 128

// ValidPart reports whether p is an address part as store@ reads it: 1 to 128 characters of lower-case letters, digits,
// '-', '_' and '.', and neither "." nor "..".
func ValidPart(p string) bool {
	if p == "" || len(p) > partMax || p == "." || p == ".." {
		return false
	}
	for _, c := range p {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// DeclarationError is a payload error at a field path. It never carries a value of the document.
type DeclarationError struct{ Path, Rule string }

func (e *DeclarationError) Error() string { return e.Path + ": " + e.Rule }

func badField(path, rule string) error { return &DeclarationError{Path: path, Rule: rule} }

// DecodeDeclaration reads the payload of a declaration: the strict profile of the bootstrap file, one mapping with
// boundary, kids and reason, recipients when it withdraws nodes, and allow_unknown when the ceremony revokes keys that no
// source of key@ knows. least is how many keys and recipients it names together at the least: 1 for a declaration that is
// delivered, and 0 for the document of the source, whose list may be emptied: that is how a person
// takes an entry back, and key@ answers it with a fact. It does not compare the boundary with the reader's.
//
//	boundary: dev
//	kids:
//	  - <RFC 7638 thumbprint>
//	recipients:              # optional
//	  - <the label of the pair of a node>
//	reason: compromise
//	allow_unknown: true      # optional
func DecodeDeclaration(payload []byte, least int) (*keyv2alpha1.KeyRevocationDeclaration, error) {
	root, err := configpayload.StrictYAML(payload)
	if err != nil {
		return nil, badField("", "not the strict YAML profile")
	}
	if root.Kind != yaml.MappingNode {
		return nil, badField("", "must be a mapping")
	}
	top := map[string]*yaml.Node{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		top[root.Content[i].Value] = root.Content[i+1]
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		switch k := root.Content[i].Value; k {
		case "boundary", "kids", "recipients", "reason", "allow_unknown":
		default:
			return nil, badField(k, "not a field of a declaration")
		}
	}
	d := &keyv2alpha1.KeyRevocationDeclaration{}
	b := top["boundary"]
	if b == nil || !configpayload.IsString(b) || !ValidPart(b.Value) {
		return nil, badField("boundary", "must be the name of a boundary")
	}
	d.Boundary = b.Value
	r := top["reason"]
	if r == nil || !configpayload.IsString(r) || !slices.Contains(ReasonCodes, r.Value) {
		return nil, badField("reason", "must be compromise, suspicion, lost-board or drill")
	}
	d.Reason = r.Value
	if a := top["allow_unknown"]; a != nil {
		if a.Kind != yaml.ScalarNode || configpayload.ScalarOf(a) != configpayload.KindBool {
			return nil, badField("allow_unknown", "must be true or false")
		}
		d.AllowUnknown = a.Value == "true"
	}
	if rs := top["recipients"]; rs != nil {
		if rs.Kind != yaml.SequenceNode || len(rs.Content) > maxDeclaredKids {
			return nil, badField("recipients", fmt.Sprintf("must be a list of at most %d labels", maxDeclaredKids))
		}
		for i, r := range rs.Content {
			path := fmt.Sprintf("recipients[%d]", i)
			if !configpayload.IsString(r) || !IsPairLabel(r.Value) {
				return nil, badField(path, "not the label of a pair")
			}
			if slices.Contains(d.Recipients, r.Value) {
				return nil, badField(path, "listed twice")
			}
			d.Recipients = append(d.Recipients, r.Value)
		}
	}
	ks := top["kids"]
	if ks == nil || ks.Kind != yaml.SequenceNode || len(ks.Content)+len(d.Recipients) < least || len(ks.Content) > maxDeclaredKids {
		return nil, badField("kids", fmt.Sprintf("must be a list of %d to %d key ids", max(least-len(d.Recipients), 0), maxDeclaredKids))
	}
	for i, k := range ks.Content {
		path := fmt.Sprintf("kids[%d]", i)
		if !configpayload.IsString(k) || !KidPattern.MatchString(k.Value) {
			return nil, badField(path, "not an RFC 7638 thumbprint")
		}
		if slices.Contains(d.Kids, k.Value) {
			return nil, badField(path, "listed twice")
		}
		d.Kids = append(d.Kids, k.Value)
	}
	return d, nil
}
