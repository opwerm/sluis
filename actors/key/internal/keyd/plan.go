package keyd

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/types/known/durationpb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/configpayload"
	"sluis.id/kits/go/pinrelease"
)

// keyPlanKind is the config kind of the KeyPlan, which key@ reads itself (config_kind.go).
const keyPlanKind = "KeyPlan"

// reasonKeyPlan is the reason of the audit fact of a KeyPlan of the source that key@ refused.
const reasonKeyPlan = "keyplan"

// KeyPlan payload: the strict profile of the bootstrap file read into the message, as store@ reads it (signed-config.md,
// "The payload"; payload.rs `key_plan`). Two implementations of one reading, held together by the vectors in
// tests/testdata/signed-config/keyplan-payloads.json. A mapping from item id to item with the one id `default`.

// parseDuration reads a duration of the bootstrap file: one whole number above zero and one unit of s, m, h or d
// (bootstrap-file.md, "Durations"). It returns the seconds.
func parseDuration(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	var per int64
	switch s[len(s)-1] {
	case 's':
		per = 1
	case 'm':
		per = 60
	case 'h':
		per = 3600
	case 'd':
		per = 86400
	default:
		return 0, false
	}
	digits := s[:len(s)-1]
	if digits == "" || len(digits) > 9 {
		return 0, false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return n * per, true
}

type mapping struct {
	path string
	m    map[string]*yaml.Node
}

func asMapping(n *yaml.Node, path string) (*mapping, error) {
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: must be a mapping", path)
	}
	out := &mapping{path: path, m: map[string]*yaml.Node{}}
	for i := 0; i+1 < len(n.Content); i += 2 {
		out.m[n.Content[i].Value] = n.Content[i+1]
	}
	return out, nil
}

func (o *mapping) at(k string) string {
	if o.path == "" {
		return k
	}
	return o.path + "." + k
}

// take removes the key and returns its node, nil when absent.
func (o *mapping) take(k string) *yaml.Node {
	n := o.m[k]
	delete(o.m, k)
	return n
}

func isNull(n *yaml.Node) bool { return configpayload.IsNull(n) }

// str is a string; an absent or null key is empty.
func (o *mapping) str(k string) (string, error) {
	n := o.take(k)
	if isNull(n) {
		return "", nil
	}
	if !configpayload.IsString(n) {
		return "", fmt.Errorf("%s: must be a string", o.at(k))
	}
	return n.Value, nil
}

// boolean is a switch: a plain true or false, and false when the key is absent. Null, a string and a number are refused,
// as store@'s reader refuses them.
func (o *mapping) boolean(k string) (bool, error) {
	n := o.take(k)
	if n == nil {
		return false, nil
	}
	if n.Kind != yaml.ScalarNode || configpayload.ScalarOf(n) != configpayload.KindBool {
		return false, fmt.Errorf("%s: must be true or false", o.at(k))
	}
	return n.Value == "true", nil
}

func (o *mapping) required(k string) (string, error) {
	s, err := o.str(k)
	if err == nil && s == "" {
		err = fmt.Errorf("%s: required", o.at(k))
	}
	return s, err
}

func (o *mapping) done() error {
	if len(o.m) > 0 {
		// An unknown key is the file's own text: name its place, not the key.
		return fmt.Errorf("%s: unknown key", o.at("<key>"))
	}
	return nil
}

// decodeKeyPlan reads the payload of a KeyPlan document: the item `default`.
func decodeKeyPlan(payload []byte) (*configv2alpha1.KeyPlan, error) {
	root, err := configpayload.StrictYAML(payload)
	if err != nil {
		return nil, err
	}
	// The schema of the kind first (REQ-DATA-038), as store@ applies it before it reads the payload.
	if err := configpayload.ValidatePayload("KeyPlan", root); err != nil {
		return nil, err
	}
	top, err := asMapping(root, "")
	if err != nil {
		return nil, errors.New("must be a mapping from item id to item")
	}
	if len(top.m) != 1 || top.m["default"] == nil {
		return nil, errors.New("a singleton kind has one item, with the id default")
	}
	o, err := asMapping(top.m["default"], "default")
	if err != nil {
		return nil, err
	}
	plan := &configv2alpha1.KeyPlan{}
	if n := o.take("purposes"); !isNull(n) {
		if n.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%s: must be a list", o.at("purposes"))
		}
		for i, item := range n.Content {
			p, err := asMapping(item, fmt.Sprintf("%s[%d]", o.at("purposes"), i))
			if err != nil {
				return nil, err
			}
			var pp configv2alpha1.KeyPurposePlan
			if pp.Purpose, err = p.required("purpose"); err != nil {
				return nil, err
			}
			if pp.Algorithm, err = p.required("algorithm"); err != nil {
				return nil, err
			}
			if pp.Slot, err = p.str("slot"); err != nil {
				return nil, err
			}
			if err := p.done(); err != nil {
				return nil, err
			}
			plan.Purposes = append(plan.Purposes, &pp)
		}
	}
	ttl, err := o.required("cache_ttl")
	if err != nil {
		return nil, err
	}
	secs, ok := parseDuration(ttl)
	if !ok {
		return nil, fmt.Errorf("%s: not a duration string", o.at("cache_ttl"))
	}
	// The cache under its built-in maximum (ADR 0006, "The cache"): the reader refuses a longer plan, as store@'s does,
	// and the shared vectors tie the two maxima (REQ-KEYS-039).
	if secs > int64(maxCacheTTL/time.Second) {
		return nil, fmt.Errorf("%s: above the built-in maximum of one hour", o.at("cache_ttl"))
	}
	plan.CacheTtl = durationpb.New(0)
	plan.CacheTtl.Seconds = secs
	if n := o.take("recipients"); !isNull(n) {
		if n.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%s: must be a list", o.at("recipients"))
		}
		for i, r := range n.Content {
			if !configpayload.IsString(r) || r.Value == "" {
				return nil, fmt.Errorf("%s[%d]: must be a non-empty string", o.at("recipients"), i)
			}
			plan.Recipients = append(plan.Recipients, r.Value)
		}
	}
	// base64url without padding, as the byte fields of the slot map are (the schema holds the alphabet).
	if n := o.take("recovery_keys"); !isNull(n) {
		if plan.RecoveryKeys, err = pinrelease.DecodeKeyList(n, o.at("recovery_keys")); err != nil {
			return nil, err
		}
	}
	if n := o.take("node_keys"); !isNull(n) {
		if plan.NodeKeys, err = pinrelease.DecodeKeyList(n, o.at("node_keys")); err != nil {
			return nil, err
		}
	}
	if n := o.take("slot_map"); !isNull(n) {
		if plan.SlotMap, err = decodeSlotMap(n, o.at("slot_map")); err != nil {
			return nil, err
		}
	}
	if plan.RemoveUnlistedWraps, err = o.boolean("remove_unlisted_wraps"); err != nil {
		return nil, err
	}
	if n := o.take("least_generations"); !isNull(n) {
		if plan.LeastGenerations, err = decodeLeast(n, o.at("least_generations")); err != nil {
			return nil, err
		}
	}
	if err := o.done(); err != nil {
		return nil, err
	}
	if _, err := plannedRecipients(plan); err != nil {
		return nil, err
	}
	if _, err := leastGenerations(plan); err != nil {
		return nil, err
	}
	return plan, nil
}

func decodeLeast(n *yaml.Node, path string) ([]*configv2alpha1.LeastGeneration, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("%s: must be a list", path)
	}
	var out []*configv2alpha1.LeastGeneration
	for i, item := range n.Content {
		o, err := asMapping(item, fmt.Sprintf("%s[%d]", path, i))
		if err != nil {
			return nil, err
		}
		l := &configv2alpha1.LeastGeneration{}
		if l.Store, err = o.str("store"); err != nil {
			return nil, err
		}
		if l.ProgramKey, err = o.str("program_key"); err != nil {
			return nil, err
		}
		if l.Purpose, err = o.str("purpose"); err != nil {
			return nil, err
		}
		if l.Tenant, err = o.str("tenant"); err != nil {
			return nil, err
		}
		if g := o.take("generation"); g != nil {
			v, err := strconv.ParseUint(g.Value, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("%s: must be a whole number from 1 to %d", o.at("generation"), maxLeastGeneration)
			}
			l.Generation = uint32(v)
		}
		if err := o.done(); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// maxLeastGeneration is the highest number that the plan may name as a least generation: the 65,536 numbers above it are left for rotations.
// A least generation is never to be lowered, so a number that is copied by mistake must leave room too.
const maxLeastGeneration = 4294901759

// leastGenerations is the least generation for each key that the plan names, after the rules of the list. store@ holds the same
// rules (rules.rs `key_plan`), with the same paths and words.
func leastGenerations(plan *configv2alpha1.KeyPlan) (map[owner]uint32, error) {
	out := map[owner]uint32{}
	for i, l := range plan.GetLeastGenerations() {
		of, path, rule := leastOwner(l)
		if rule != "" {
			return nil, fmt.Errorf("least_generations[%d]%s %s", i, path, rule)
		}
		if l.GetGeneration() == 0 {
			return nil, fmt.Errorf("least_generations[%d].generation starts at 1", i)
		}
		if l.GetGeneration() > maxLeastGeneration {
			return nil, fmt.Errorf("least_generations[%d].generation is at most %d: a rotation needs a number above it", i, maxLeastGeneration)
		}
		if _, twice := out[of]; twice {
			return nil, fmt.Errorf("least_generations[%d] is listed twice", i)
		}
		out[of] = l.GetGeneration()
	}
	return out, nil
}

// leastOwner is the data key that an entry of least_generations names. When the entry names none, it is the place in the entry
// ("" for the entry itself) and the rule that is broken.
func leastOwner(l *configv2alpha1.LeastGeneration) (of owner, path, rule string) {
	name, program, purpose, tenant := l.GetStore(), l.GetProgramKey(), l.GetPurpose(), l.GetTenant()
	named := 0
	for _, n := range []string{name, program, purpose} {
		if n != "" {
			named++
		}
	}
	if named != 1 || name != "" && !validStore(name) || program != "" && !validProgramKey(program) {
		return owner{}, "", "names one KV store with store, one key of a program as <program>.<key> with program_key, or one data key with purpose"
	}
	// Whether the key of the purpose is a tenant's: never, always, or either.
	var mayHave, mustHave bool
	switch {
	case name != "":
		of = owner{purpose: secretPurpose, store: name}
	case program != "":
		of = owner{purpose: programPurpose, program: program}
	default:
		switch purpose {
		case "grant", "cookie":
		case "data":
			mayHave = true
		case "chain", "credential", "evidence":
			mayHave, mustHave = true, true
		default:
			return owner{}, ".purpose", "is grant, cookie, data, chain, credential or evidence: a KV store is named with store and a key of a program with program_key, and mac and pseudonym get no new generation"
		}
		of = owner{purpose: purpose, tenant: tenant}
	}
	switch {
	case tenant != "" && !mayHave:
		return owner{}, ".tenant", "goes only with the purpose data, chain, credential or evidence"
	case tenant == "" && mustHave:
		return owner{}, ".tenant", "is required: the key of chain, credential and evidence is a tenant's"
	case tenant != "" && !validTenant(tenant):
		return owner{}, ".tenant", "is not the name of a tenant"
	}
	return of, "", ""
}

// decodeSlotMap reads the slot map of the KeyPlan (D20b) with the one reader that the card driver uses too
// (pinrelease.DecodeSlotMap), so that key@ and the driver cannot read one signed slot map two ways. Whether a key parses,
// and what an attestation says, is checked where the entry is used (pinrelease.go), so that one bad entry refuses the
// release of its node and not the whole KeyPlan. A KeyPlan without a slot map is valid and lists no node, so no PIN is
// released (the peers refuse with "unlisted").
func decodeSlotMap(n *yaml.Node, path string) ([]*configv2alpha1.NodeSlotMap, error) {
	return pinrelease.DecodeSlotMap(n, path)
}
