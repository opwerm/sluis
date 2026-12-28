package pinrelease

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"atoom.id/key/pair"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/configpayload"
)

// The KeyPlan has one of two forms (ADR 0101). In the older form every recipient is the RFC 7638 thumbprint of a P-384
// key. In the form that names pairs every recipient is the label of a pair of an ML-KEM-1024 key and a P-384 key, and
// recovery_keys and node_keys hold the public halves. key@ and the card driver apply the rules of the second form with
// this one code, and store@ applies the same rules in Rust (actors/store/src/config/rules.rs), with the same paths and
// the same words. tests/testdata/signed-config/plan-pair-cases.json holds the two together.

// PairSize is the length of the joined public pair: the ML-KEM-1024 half, then the uncompressed P-384 point.
const PairSize = pair.PublicSize

const (
	pairLabelLen  = 52
	thumbLen      = 43
	compressedLen = 49
)

// p384SPKIHead is what stands before the point in the SubjectPublicKeyInfo of an uncompressed P-384 key.
var p384SPKIHead = []byte{
	0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
	0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
}

// Pair is what the loaders need of a public pair: its label and its P-384 half.
type Pair struct {
	Label string
	Point []byte // the uncompressed P-384 point
}

// SPKI is the P-384 half as a SubjectPublicKeyInfo, the encoding of a key of the slot map.
func (p Pair) SPKI() []byte { return slices.Concat(p384SPKIHead, p.Point) }

// PairOf reads a joined public pair with atoom's reader, which refuses another length, an ML-KEM-1024 half that is not
// encoded as one and a point that is not on P-384.
func PairOf(public []byte) (Pair, error) {
	p, err := pair.ParsePublic(public)
	if err != nil {
		return Pair{}, err
	}
	return Pair{Label: p.Label(), Point: p.P384()}, nil
}

// JoinPair joins the two public halves of a pair in atoom's encoding, for whoever makes a pair rather than reads one:
// the ML-KEM-1024 encapsulation key, then the uncompressed P-384 point.
func JoinPair(mlkem1024, p384Point []byte) ([]byte, error) {
	p, err := pair.NewPublic(mlkem1024, p384Point)
	if err != nil {
		return nil, err
	}
	return p.Bytes(), nil
}

// IsThumbprint says whether s has the form of an RFC 7638 thumbprint: the unpadded base64url of 32 bytes, in its one
// spelling.
func IsThumbprint(s string) bool {
	if len(s) != thumbLen {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

// IsPairLabel says whether s has the form of the label of a pair: SHA-256 in lower-case base32 without padding. The
// last of the 52 characters holds one bit of the digest, so it is "a" or "q".
func IsPairLabel(s string) bool {
	if len(s) != pairLabelLen || (s[pairLabelLen-1] != 'a' && s[pairLabelLen-1] != 'q') {
		return false
	}
	return !strings.ContainsFunc(s, func(c rune) bool { return (c < 'a' || c > 'z') && (c < '2' || c > '7') })
}

// NamesPairs says whether a KeyPlan is of the form that names pairs: it has node_keys, or a recipient that is the label
// of a pair, or a recovery key of the length of a pair.
func NamesPairs(recipients []string, recoveryKeys, nodeKeys [][]byte) bool {
	return len(nodeKeys) > 0 || slices.ContainsFunc(recipients, IsPairLabel) ||
		slices.ContainsFunc(recoveryKeys, func(k []byte) bool { return len(k) == PairSize })
}

// PlanRefusal is a rule of the KeyPlan that a field breaks. It names the field and never a key.
type PlanRefusal struct{ Path, Rule string }

func (r *PlanRefusal) Error() string { return r.Path + " " + r.Rule }

func refuse(rule, format string, at ...any) error {
	return &PlanRefusal{Path: fmt.Sprintf(format, at...), Rule: rule}
}

// CheckRecipients applies the rules of the list `recipients` in both forms: each entry is a thumbprint or the label of a
// pair, and none is listed twice.
func CheckRecipients(recipients []string) error {
	seen := map[string]bool{}
	for i, id := range recipients {
		if !IsThumbprint(id) && !IsPairLabel(id) {
			return refuse("is not an RFC 7638 thumbprint or the label of a pair", "recipients[%d]", i)
		}
		if seen[id] {
			return refuse("is listed twice", "recipients[%d]", i)
		}
		seen[id] = true
	}
	return nil
}

// PlanPairs are the pairs of a KeyPlan that passed the rules: of the backup recovery keys and of the nodes.
type PlanPairs struct{ Recovery, Nodes []Pair }

// NodeOf is the pair of the node whose P-384 half is the key spki, or false.
func (p PlanPairs) NodeOf(spki []byte) (Pair, bool) {
	for _, n := range p.Nodes {
		if bytes.Equal(n.SPKI(), spki) {
			return n, true
		}
	}
	return Pair{}, false
}

// CheckPairPlan applies the rules of a KeyPlan that names pairs (NamesPairs). Every recipient is a label. The labels of
// recovery_keys and node_keys together are exactly the recipients. No P-384 half appears twice. A recovery key's half is
// no key of the slot map, and every wrapping key of the slot map is the half of one entry of node_keys, of one node
// only.
func CheckPairPlan(recipients []string, recoveryKeys, nodeKeys [][]byte, slotMap []*configv2alpha1.NodeSlotMap) (PlanPairs, error) {
	var out PlanPairs
	if err := CheckRecipients(recipients); err != nil {
		return out, err
	}
	for i, id := range recipients {
		if !IsPairLabel(id) {
			return out, refuse("is a thumbprint in a plan that names pairs: one plan has one form", "recipients[%d]", i)
		}
	}
	labels, points := map[string]bool{}, map[string]bool{}
	read := func(list string, i int, public []byte) (Pair, error) {
		no := func(rule string) (Pair, error) { return Pair{}, refuse(rule, "%s[%d]", list, i) }
		if len(public) == len(p384SPKIHead)+pair.P384Size && bytes.HasPrefix(public, p384SPKIHead) {
			return no("is a key of the older form in a plan that names pairs: one plan has one form")
		}
		p, err := PairOf(public)
		if err != nil {
			return no("is not the joined public pair of an ML-KEM-1024 and a P-384 key")
		}
		switch {
		case !slices.Contains(recipients, p.Label):
			return no("has a label that recipients does not list")
		case labels[p.Label]:
			return no("is listed twice")
		case points[string(p.Point)]:
			return no("has a P-384 half that another entry has")
		}
		labels[p.Label], points[string(p.Point)] = true, true
		return p, nil
	}
	for i, k := range recoveryKeys {
		p, err := read("recovery_keys", i, k)
		if err != nil {
			return PlanPairs{}, err
		}
		if inSlotMap(slotMap, p.Point) {
			return PlanPairs{}, refuse("has the P-384 half of a key of a node in the slot map", "recovery_keys[%d]", i)
		}
		out.Recovery = append(out.Recovery, p)
	}
	for i, k := range nodeKeys {
		p, err := read("node_keys", i, k)
		if err != nil {
			return PlanPairs{}, err
		}
		out.Nodes = append(out.Nodes, p)
	}
	for i, id := range recipients {
		if !labels[id] {
			return PlanPairs{}, refuse("has no pair in recovery_keys or node_keys", "recipients[%d]", i)
		}
	}
	used := map[string]bool{}
	for n, node := range slotMap {
		for s, k := range node.GetSlots() {
			if k.GetPurpose() != wrappingPurpose {
				continue
			}
			p, ok := out.NodeOf(k.GetPublicKey())
			if !ok {
				return PlanPairs{}, refuse("is not the P-384 half of an entry of node_keys", "slot_map[%d].slots[%d].public_key", n, s)
			}
			if used[p.Label] {
				return PlanPairs{}, refuse("is the wrapping key of another node of the slot map", "slot_map[%d].slots[%d].public_key", n, s)
			}
			used[p.Label] = true
		}
	}
	return out, nil
}

// inSlotMap says whether a key of the slot map holds the point, uncompressed or compressed: whatever its encoding, it
// ends with one of the two.
func inSlotMap(slotMap []*configv2alpha1.NodeSlotMap, point []byte) bool {
	compressed := make([]byte, compressedLen)
	compressed[0] = 2 | point[len(point)-1]&1
	copy(compressed[1:], point[1:compressedLen])
	for _, n := range slotMap {
		for _, k := range n.GetSlots() {
			if bytes.HasSuffix(k.GetPublicKey(), point) || bytes.HasSuffix(k.GetPublicKey(), compressed) {
				return true
			}
		}
	}
	return false
}

// DecodeKeyList reads recovery_keys or node_keys of the KeyPlan: a list of byte strings, each base64url without
// padding. path names the list in the errors.
func DecodeKeyList(n *yaml.Node, path string) ([][]byte, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("%s: must be a list", path)
	}
	var out [][]byte
	for i, k := range n.Content {
		b, err := base64.RawURLEncoding.Strict().DecodeString(k.Value)
		if !configpayload.IsString(k) || k.Value == "" || err != nil {
			return nil, fmt.Errorf("%s[%d]: must be base64url without padding", path, i)
		}
		out = append(out, b)
	}
	return out, nil
}
