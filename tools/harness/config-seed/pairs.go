package main

// The pairs of a KeyPlan and a BackupPlan (ADR 0101, docs/reference/signed-config.md, "The two forms of a KeyPlan and a
// BackupPlan"). One plan has one form, and the two plans change together: an input that gives one of them a pair and the
// other a P-384 key is an error. A pair is given as its public halves only, and its label is computed here: no label that
// somebody gives is believed.

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/pinrelease"
	"sluis.id/tools/internal/jsondoc"
)

// form is which keys the input of the KeyPlan names.
type form int

const (
	formNone  form = iota // the input names no key: a first start
	formP384              // thumbprints and SubjectPublicKeyInfo of P-384 keys
	formPairs             // public pairs
)

// The roles of a recipient of a BackupPlan.
var backupRoles = []string{"restore", "recovery"}

// keyInput is the KeyPlan's part of the options, read and judged.
type keyInput struct {
	form            form
	recovery, nodes [][]byte // formPairs: the joined public pairs
	labels          []string // formPairs: the labels of recovery and then of nodes
}

// publicPair reads one public pair: base64url without padding, 1,665 octets, one word on its line.
func publicPair(s string) ([]byte, pinrelease.Pair, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || strings.ContainsAny(s, " \t\r\n") {
		return nil, pinrelease.Pair{}, errors.New("is not one public pair in base64url without padding (a label is not given: it is computed)")
	}
	if len(b) != pinrelease.PairSize {
		return nil, pinrelease.Pair{}, fmt.Errorf("has %d octets, and a public pair has %d", len(b), pinrelease.PairSize)
	}
	p, err := pinrelease.PairOf(b)
	if err != nil {
		return nil, pinrelease.Pair{}, errors.New("is not the public pair of an ML-KEM-1024 and a P-384 key")
	}
	return b, p, nil
}

// readKeyInput judges the KeyPlan's input of the options: one form, each key of its form's length, no pair twice.
func readKeyInput(o Options) (keyInput, error) {
	var in keyInput
	older := len(o.Recipients) > 0
	var pairRecovery []string
	for i, k := range o.RecoveryKeys {
		b, err := base64.RawURLEncoding.Strict().DecodeString(k)
		switch {
		case err != nil:
			return in, fmt.Errorf("recovery key %d is not base64url without padding", i)
		case len(b) == p384SPKISize:
			older = true
		case len(b) == pinrelease.PairSize:
			pairRecovery = append(pairRecovery, k)
		default:
			return in, fmt.Errorf("recovery key %d has %d octets: a P-384 SubjectPublicKeyInfo has %d and a public pair %d",
				i, len(b), p384SPKISize, pinrelease.PairSize)
		}
	}
	pairs := len(o.NodeKeys) > 0 || len(pairRecovery) > 0
	switch {
	case pairs && older:
		return in, errors.New("one plan has one form: the input of the KeyPlan has pairs beside P-384 keys or thumbprints (with pairs, the recipients are computed and none is given)")
	case older:
		in.form = formP384
		return in, nil
	case !pairs:
		return in, nil
	}
	in.form = formPairs
	seen := map[string]bool{}
	read := func(what string, list []string) ([][]byte, error) {
		var out [][]byte
		for i, k := range list {
			b, p, err := publicPair(k)
			if err != nil {
				return nil, fmt.Errorf("%s %d %w", what, i, err)
			}
			if seen[p.Label] {
				return nil, fmt.Errorf("%s %d is a pair that is listed twice", what, i)
			}
			seen[p.Label] = true
			in.labels = append(in.labels, p.Label)
			out = append(out, b)
		}
		return out, nil
	}
	var err error
	if in.recovery, err = read("recovery pair", pairRecovery); err != nil {
		return in, err
	}
	if in.nodes, err = read("node key", o.NodeKeys); err != nil {
		return in, err
	}
	return in, nil
}

// p384SPKISize is the length of the SubjectPublicKeyInfo of an uncompressed P-384 key.
const p384SPKISize = 120

// withPairs fills the KeyPlan with pairs: the recipients (their labels, computed), node_keys and recovery_keys.
func withPairs(doc jsondoc.Value, in keyInput) error {
	item, err := emptyList(doc, "recipients")
	if err != nil {
		return err
	}
	texts := func(list [][]byte) jsondoc.Array {
		out := jsondoc.Array{}
		for _, b := range list {
			out = append(out, base64.RawURLEncoding.EncodeToString(b))
		}
		return out
	}
	for _, key := range []string{"node_keys", "recovery_keys"} {
		if v, ok := item.Get(key); ok {
			if l, isList := v.(jsondoc.Array); !isList || len(l) != 0 {
				return fmt.Errorf("the source's list %q is not empty", key)
			}
		}
	}
	labels := jsondoc.Array{}
	for _, l := range in.labels {
		labels = append(labels, l)
	}
	item.Set("recipients", labels)
	if len(in.recovery) > 0 {
		item.Set("recovery_keys", texts(in.recovery))
	}
	if len(in.nodes) > 0 {
		item.Set("node_keys", texts(in.nodes))
	}
	return nil
}

// checkPairPlan holds the filled KeyPlan to the rules that key@ and the card driver have for a plan of pairs, with their own
// code, the slot map included.
func checkPairPlan(doc jsondoc.Value, in keyInput) error {
	item, err := defaultItem(doc)
	if err != nil {
		return err
	}
	plan := &configv2alpha1.KeyPlan{}
	if slots, ok := item.Get("slot_map"); ok {
		only := &jsondoc.Object{}
		only.Set("slot_map", slots)
		if err := protojson.Unmarshal(jsondoc.Marshal(only), plan); err != nil {
			return errors.New("the slot map is not the one of a KeyPlan")
		}
	}
	_, err = pinrelease.CheckPairPlan(in.labels, in.recovery, in.nodes, plan.GetSlotMap())
	var refused *pinrelease.PlanRefusal
	if errors.As(err, &refused) {
		var n int
		if _, scan := fmt.Sscanf(refused.Path, "slot_map[%d]", &n); scan == nil && n < len(plan.GetSlotMap()) {
			return fmt.Errorf("the slot map entry of the node %q: %w", plan.GetSlotMap()[n].GetNode(), err)
		}
	}
	return err
}

// backupKeys reads the lines `<role> <public pair>` that replace the P-384 keys of the BackupPlan.
func backupKeys(lines []string) (map[string][]byte, error) {
	out := map[string][]byte{}
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) != 2 || !slices.Contains(backupRoles, f[0]) {
			return nil, fmt.Errorf("backup key %d is not `restore <public pair>` or `recovery <public pair>`", i)
		}
		if _, dup := out[f[0]]; dup {
			return nil, fmt.Errorf("backup key %d names the role %s twice", i, f[0])
		}
		b, _, err := publicPair(f[1])
		if err != nil {
			return nil, fmt.Errorf("backup key %d %w", i, err)
		}
		for role, other := range out {
			if slices.Equal(other, b) {
				return nil, fmt.Errorf("backup key %d is the pair of the role %s: one pair is listed twice", i, role)
			}
		}
		out[f[0]] = b
	}
	return out, nil
}

// fillBackupPlan puts the given pairs in place of the P-384 keys of their roles, and then judges the form of the plan
// against the KeyPlan's: every recipient of one form, and the same form as the keys of the KeyPlan, when the input names any.
// It reports whether it changed the document.
func fillBackupPlan(doc jsondoc.Value, keys map[string][]byte, plan form) (bool, error) {
	item, err := defaultItem(doc)
	if err != nil {
		return false, err
	}
	v, ok := item.Get("recipients")
	list, isList := v.(jsondoc.Array)
	if ok && !isList {
		return false, errors.New("the item default's recipients are no list")
	}
	changed := false
	used := map[string]bool{}
	var pairs, older int
	for i, e := range list {
		r, _ := e.(*jsondoc.Object)
		if r == nil {
			return false, fmt.Errorf("recipient %d is not an object", i)
		}
		role, _ := r.Get("role")
		name, _ := role.(string)
		key, _ := r.Get("public_key")
		text, _ := key.(string)
		b, err := base64.RawStdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/", "=", "").Replace(text))
		if err != nil {
			return false, fmt.Errorf("recipient %d: the public key is not base64", i)
		}
		if given, ok := keys[name]; ok {
			used[name] = true
			if len(b) == p384SPKISize {
				b, changed = given, true
				r.Set("public_key", base64.StdEncoding.EncodeToString(b))
			}
		}
		switch len(b) {
		case pinrelease.PairSize:
			pairs++
		case p384SPKISize:
			older++
		default:
			return false, fmt.Errorf("recipient %d: the public key has %d octets, neither a P-384 key nor a pair", i, len(b))
		}
	}
	for role := range keys {
		if !used[role] {
			return false, fmt.Errorf("a backup key is given for the role %s, and the BackupPlan has no recipient of it", role)
		}
	}
	switch {
	case pairs > 0 && older > 0:
		return false, errors.New("one plan has one form: the BackupPlan has pairs beside P-384 keys")
	case plan == formPairs && older > 0:
		return false, errors.New("the BackupPlan and the KeyPlan change together: the KeyPlan gets pairs, and the BackupPlan has P-384 keys (-backup-keys)")
	case plan == formP384 && pairs > 0:
		return false, errors.New("the BackupPlan and the KeyPlan change together: the KeyPlan gets P-384 keys, and the BackupPlan has pairs")
	}
	return changed, nil
}

// newPublicPair makes a pair and gives its public halves. The private halves are kept nowhere.
func newPublicPair() ([]byte, error) {
	kem, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	p384, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return pinrelease.JoinPair(kem.EncapsulationKey().Bytes(), p384.PublicKey().Bytes())
}

// NewBackupKeys writes a file of backup keys for a run that has none, one new pair for each role. Nobody holds the private
// halves, as nobody holds those of the committed BackupPlan's P-384 keys: an installation that wants to open its archives
// names keys of its own. A file that is there is never written over.
func NewBackupKeys(path string) error {
	var out strings.Builder
	for _, role := range backupRoles {
		b, err := newPublicPair()
		if err != nil {
			return err
		}
		fmt.Fprintf(&out, "%s %s\n", role, base64.RawURLEncoding.EncodeToString(b))
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // public keys
	if err != nil {
		return err
	}
	if _, err := f.WriteString(out.String()); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
