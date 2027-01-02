package keyd

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/configpayload"
	"sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/registry"
)

// boundaryKind is the config kind of the Boundary, which key@ reads itself (config_kind.go; REQ-KEYS-111): it gives the
// environment, which the floor of the software key driver reads.
const boundaryKind = "Boundary"

// reasonBoundary is the reason of the audit fact of a Boundary of the source that key@ refused.
const reasonBoundary = "boundary"

// validPart reports whether p is an address part as store@ reads it (kits/go/pinrelease).
func validPart(p string) bool { return pinrelease.ValidPart(p) }

// decodeBoundary reads the payload of a Boundary document as store@ reads it (payload.rs `boundary`; the vectors in
// tests/testdata/signed-config/boundary-payloads.json hold the two readers together): the item `default` with the name,
// kind, level, environment and issuer, an optional uid_block, declared_kinds, default_tenant, device_verification_client,
// console_client, trust_domain, agent_sessions_per_client, acr_values_supported, token_certificate and edge, and no other key.
func decodeBoundary(payload []byte) (*configv2alpha1.Boundary, error) {
	root, err := configpayload.StrictYAML(payload)
	if err != nil {
		return nil, err
	}
	// The schema of the kind first (REQ-DATA-038), as store@ applies it before it reads the payload.
	if err := configpayload.ValidatePayload("Boundary", root); err != nil {
		return nil, err
	}
	return readBoundary(root)
}

// decodeBoundaryOf is decodeBoundary for the key@ that serves the boundary `serves`: a Boundary of another name is a refused
// document (REQ-KEYS-385). The name is bound into every wrap of a data key, so there is no way past this.
func decodeBoundaryOf(serves string) func([]byte) (*configv2alpha1.Boundary, error) {
	return func(payload []byte) (*configv2alpha1.Boundary, error) {
		b, err := decodeBoundary(payload)
		if err != nil {
			return nil, err
		}
		if b.GetName() != serves {
			return nil, fmt.Errorf("it is named %q, and this key@ serves %q: start it with --boundary %q, or correct the name in the Boundary",
				b.GetName(), serves, b.GetName())
		}
		return b, nil
	}
}

// decodeBoundaryUnvalidated is decodeBoundary without the schema, for the tests that hold the rules of the reader on their
// own: behind the schema they are never reached, and a rule that is never reached is a rule nobody notices missing (store@'s
// decode_unvalidated is the same).
func decodeBoundaryUnvalidated(payload []byte) (*configv2alpha1.Boundary, error) {
	root, err := configpayload.StrictYAML(payload)
	if err != nil {
		return nil, err
	}
	return readBoundary(root)
}

// readBoundary reads a document that has passed the schema.
func readBoundary(root *yaml.Node) (*configv2alpha1.Boundary, error) {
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
	b := &configv2alpha1.Boundary{}
	for _, f := range []struct {
		key string
		to  *string
	}{{"name", &b.Name}, {"kind", &b.Kind}, {"level", &b.Level}} {
		if *f.to, err = o.required(f.key); err != nil {
			return nil, err
		}
	}
	if b.Environment, err = o.required("environment"); err != nil {
		return nil, err
	}
	switch b.Environment {
	case "development", "staging", "production":
	default:
		return nil, fmt.Errorf("%s: not one of the values of the schema", o.at("environment"))
	}
	if b.Issuer, err = o.required("issuer"); err != nil {
		return nil, err
	}
	if !httpURL(b.Issuer) {
		return nil, fmt.Errorf("%s: must be an http or https URL", o.at("issuer"))
	}
	if n := o.take("uid_block"); n != nil {
		u, err := parseUint32(n)
		if err != nil {
			return nil, fmt.Errorf("%s: must be a non-negative integer", o.at("uid_block"))
		}
		b.UidBlock = u
	}
	if n := o.take("declared_kinds"); !isNull(n) {
		if n.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%s: must be a list", o.at("declared_kinds"))
		}
		for i, k := range n.Content {
			if !configpayload.IsString(k) || k.Value == "" {
				return nil, fmt.Errorf("%s[%d]: must be a non-empty string", o.at("declared_kinds"), i)
			}
			if kind, ok := registry.KindByName(k.Value); !ok || kind.Class != "config" {
				return nil, fmt.Errorf("declared_kinds[%d]: not a config kind of the registry", i)
			}
			b.DeclaredKinds = append(b.DeclaredKinds, k.Value)
		}
	}
	if b.DefaultTenant, err = o.str("default_tenant"); err != nil {
		return nil, err
	}
	if b.DefaultTenant != "" && !validTenant(b.DefaultTenant) {
		return nil, fmt.Errorf("%s: not a valid tenant id", o.at("default_tenant"))
	}
	// The client of the device approval page: key@ does nothing with it, and reads it because it refuses a key it does not know.
	if b.DeviceVerificationClient, err = o.str("device_verification_client"); err != nil {
		return nil, err
	}
	if b.DeviceVerificationClient != "" && !validPart(b.DeviceVerificationClient) {
		return nil, fmt.Errorf("%s: is not a client id", o.at("device_verification_client"))
	}
	// The client of the console (ADR 0111): read for the same reason.
	if b.ConsoleClient, err = o.str("console_client"); err != nil {
		return nil, err
	}
	if b.ConsoleClient != "" && !validPart(b.ConsoleClient) {
		return nil, fmt.Errorf("%s: is not a client id", o.at("console_client"))
	}
	// The trust domain that names the workloads (ADR 0022): read for the same reason.
	if b.TrustDomain, err = o.str("trust_domain"); err != nil {
		return nil, err
	}
	if b.TrustDomain != "" && !trustDomain(b.TrustDomain) {
		return nil, fmt.Errorf("%s: is not a SPIFFE trust domain", o.at("trust_domain"))
	}
	// The cap of agent sessions (ADR 0018): read for the same reason.
	if n := o.take("agent_sessions_per_client"); n != nil {
		u, err := parseUint32(n)
		if err != nil || u > maxAgentSessions {
			return nil, fmt.Errorf("%s: must be an integer from 0 to %d", o.at("agent_sessions_per_client"), maxAgentSessions)
		}
		b.AgentSessionsPerClient = u
	}
	if n := o.take("acr_values_supported"); !isNull(n) {
		if n.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%s: must be a list", o.at("acr_values_supported"))
		}
		for i, k := range n.Content {
			at := fmt.Sprintf("%s[%d]", o.at("acr_values_supported"), i)
			switch {
			case i >= maxACRValuesSupported:
				return nil, fmt.Errorf("%s: is more than the most a boundary lists", at)
			case !configpayload.IsString(k) || !acrValue(k.Value):
				return nil, fmt.Errorf("%s: is not an acr value", at)
			case slices.Contains(b.AcrValuesSupported, k.Value):
				return nil, fmt.Errorf("%s: is listed twice", at)
			}
			b.AcrValuesSupported = append(b.AcrValuesSupported, k.Value)
		}
	}
	if b.TokenCertificate, err = o.boolean("token_certificate"); err != nil {
		return nil, err
	}
	// What stands between the installation and the internet (ADR 0061): read for the same reason.
	if b.Edge, err = o.str("edge"); err != nil {
		return nil, err
	}
	switch b.Edge {
	case "", "cloudflare", "forwarder":
	default:
		return nil, fmt.Errorf("%s: not one of the values of the schema", o.at("edge"))
	}
	if err := o.done(); err != nil {
		return nil, err
	}
	return b, nil
}

// trustDomain reports whether s is a SPIFFE trust domain as store@ checks it.
func trustDomain(s string) bool {
	return len(s) <= 255 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789.-_") == ""
}

// maxAgentSessions is the highest agent_sessions_per_client (store@ checks the same bound).
const maxAgentSessions = 20

// maxACRValuesSupported is the most acr values a boundary lists (store@ checks the same bound).
const maxACRValuesSupported = 16

// acrValue reports whether s is an acr value as a token carries it and a request names it in acr_values: 1 to 256 bytes of
// visible ASCII without a quote, a backslash or a space. It may begin with - or _.
func acrValue(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// httpURL reports whether s is an http or https URL as store@ checks it: a scheme, something after it, and no white
// space or control character. Whether plain http is allowed is the environment's floor, which store@ checks for the set.
func httpURL(s string) bool {
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		rest, ok = strings.CutPrefix(s, "http://")
	}
	if !ok || rest == "" {
		return false
	}
	for _, c := range s {
		if unicode.IsSpace(c) || unicode.IsControl(c) {
			return false
		}
	}
	return true
}

var jsonInteger = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// parseUint32 reads a plain scalar that is a non-negative integer of 32 bits.
func parseUint32(n *yaml.Node) (uint32, error) {
	// The strict profile reads a plain scalar as a number only where it matches the JSON grammar, so 010, 0x1F, +1 and
	// 1_000 are strings there, and a field that wants a number refuses them; 1.5 and 1e3 are numbers that are no integer.
	if n.Kind != yaml.ScalarNode || configpayload.ScalarOf(n) != configpayload.KindNumber || !jsonInteger.MatchString(n.Value) {
		return 0, errors.New("not an integer")
	}
	u, err := strconv.ParseUint(n.Value, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(u), nil
}
