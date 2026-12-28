package main

// The pairs of a KeyPlan and a BackupPlan (ADR 0101, docs/reference/signed-config.md): every key that either plan names is a
// public pair of an ML-KEM-1024 and a P-384 key. A pair is given as its public halves only, and its label is computed here:
// no label that somebody gives is believed.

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

// The roles of a recipient of a BackupPlan.
var backupRoles = []string{"restore", "recovery"}

// keyInput is the KeyPlan's part of the options, read and judged. It is empty at a first start, which names no key.
type keyInput struct {
	recovery, nodes [][]byte // the joined public pairs
	labels          []string // the labels of recovery and then of nodes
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

// readKeyInput judges the KeyPlan's input of the options: each key is a public pair, and none is there twice.
func readKeyInput(o Options) (keyInput, error) {
	var in keyInput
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
	if in.recovery, err = read("recovery key", o.RecoveryKeys); err != nil {
		return in, err
	}
	in.nodes, err = read("node key", o.NodeKeys)
	return in, err
}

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

// checkPairPlan holds the filled KeyPlan to the rules that key@ and the card driver have for it, with their own code, the
// slot map included.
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

// backupKeys reads the lines `<role> <public pair>` that replace the pairs of the BackupPlan.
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

// fillBackupPlan puts the given pairs in place of those of their roles, and refuses a plan with a recipient that is then no
// public pair. It reports whether it changed the document.
func fillBackupPlan(doc jsondoc.Value, keys map[string][]byte) (bool, error) {
	item, err := defaultItem(doc)
	if err != nil {
		return false, err
	}
	v, ok := item.Get("recipients")
	list, isList := v.(jsondoc.Array)
	if ok && !isList {
		return false, errors.New("the item default's recipients are no list")
	}
	used := map[string]bool{}
	for i, e := range list {
		r, _ := e.(*jsondoc.Object)
		if r == nil {
			return false, fmt.Errorf("recipient %d is not an object", i)
		}
		role, _ := r.Get("role")
		name, _ := role.(string)
		if given, ok := keys[name]; ok {
			used[name] = true
			r.Set("public_key", base64.StdEncoding.EncodeToString(given))
			continue
		}
		key, _ := r.Get("public_key")
		text, _ := key.(string)
		// The Protobuf JSON mapping takes both alphabets of base64, with and without padding.
		if _, _, err := publicPair(strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(text)); err != nil {
			return false, fmt.Errorf("recipient %d: the public key %w", i, err)
		}
	}
	for role := range keys {
		if !used[role] {
			return false, fmt.Errorf("a backup key is given for the role %s, and the BackupPlan has no recipient of it", role)
		}
	}
	return len(used) > 0, nil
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

// NewBackupKeys writes a file of backup keys for a run whose archives nobody will open, one new pair for each role: nobody
// holds the private halves, as nobody holds those of the committed BackupPlan. An installation that wants to open its
// archives names pairs of its own. A file that is there is never written over.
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
