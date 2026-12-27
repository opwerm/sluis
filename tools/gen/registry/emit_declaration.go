package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

// The declarations of atoom's state block (ADR 0066, "sluis declares its kinds as data"; atoom records 0028, 0030 and 0032): one
// `atoom.state.v1alpha1.Declaration` per product that owns kinds of the registry, in the Protobuf JSON mapping that atoom's
// `files::parse_declaration` reads, and the descriptor set of the config messages that a typed config kind names. sluis declares
// its own kinds under the name `sluis`; the rows with `owned_by: audit` are declared under audit's name until audit's release
// carries its own declaration (ADR 0066, Q4 A, step S11).
const (
	declarationDir = "kits/rust/sluis-registry/declarations"
	// configProto is the file of the config messages; the descriptor set holds it and every file it imports.
	configProto = "proto/sluis/config/v2alpha1/config.proto"
	// configPackage is the package of the config messages: a config kind's message is <configPackage>.<kind name>.
	configPackage = "sluis.config.v2alpha1"
	// descriptorFile is the descriptor set, beside the declarations.
	descriptorFile = "config.binpb"
	// sluisDeclaration is the name sluis declares its own kinds under.
	sluisDeclaration = "sluis"
)

// scopeEither: the tenant-scoped kinds whose items may also name no tenant (atoom record 0030, SCOPE_EITHER). The registry row
// says `boundary+tenant`; the state block accepts an empty tenant, kept as `-`, for these three only (atoom record 0030). Listed here so a
// reviewer sees each one.
var scopeEither = map[string]string{
	// kinds.yaml, notes: the boundary purposes (grant, cookie, mac, data) are wraps at tenant `-`.
	"DataKeyWrap": "the boundary's own data keys are wrapped at no tenant",
	// ADR 0041: a revocation of a boundary's key, purpose or recipient names no tenant.
	"KeyRevocation": "a revocation of a boundary key names no tenant",
	// ADR 0036, "Inside sluis": a bucket of a source address is no tenant's.
	"RateWindow": "a bucket of a source address names no tenant",
}

// opaquePayload: the config kinds whose signed document is one item, `default`, with the payload's bytes as they are (atoom
// PAYLOAD_FORM_OPAQUE); every other config kind's document is a mapping of ids to items (ADR 0066, "sluis declares its kinds as
// data"). An opaque kind declares no message: its reader parses the bytes.
var opaquePayload = map[string]string{
	"Policy":               "one Cedar file",
	"RegulatedPartyPolicy": "one Cedar file",
	"GrantVocabulary":      "the vocabulary document, which policy parses",
}

// declaredKind is a `KindDeclaration` in the Protobuf JSON mapping: a field at its default value is left out, a duration is
// "<seconds>s", an enum is its value's name.
type declaredKind struct {
	Name       string   `json:"name"`
	Segment    string   `json:"segment"`
	Class      string   `json:"class"`
	Scope      string   `json:"scope"`
	Treatment  string   `json:"treatment"`
	TTLDefault string   `json:"ttlDefault,omitempty"`
	TTLMax     string   `json:"ttlMax,omitempty"`
	LeaseHold  string   `json:"leaseHold,omitempty"`
	Indexes    []string `json:"indexes,omitempty"`
	Watchable  bool     `json:"watchable,omitempty"`
	SelfScoped bool     `json:"selfScoped,omitempty"`
	Payload    string   `json:"payload,omitempty"`
	Message    string   `json:"message,omitempty"`
}

type declaration struct {
	Name  string         `json:"name"`
	Kinds []declaredKind `json:"kinds"`
}

// ownIDsByTheHost names the self-scoped kinds whose own-id rule store@'s rules hook holds alone, without the block's
// selfScoped flag. The block's flag has no exception, and ReplayGuard needs one: session and exchange create the mark of
// a client assertion under one name (actors/store/src/host.rs, marks_assertion). Every other verb and id of the kind
// stays bound to the caller's own name by the hook, from the generated rule table.
var ownIDsByTheHost = map[string]bool{"ReplayGuard": true}

var (
	classEnum     = map[string]string{"config": "CLASS_CONFIG", "secret": "CLASS_SECRET", "durable": "CLASS_DURABLE", "temp": "CLASS_TEMP"}
	treatmentEnum = map[string]string{"plain": "TREATMENT_PLAIN", "hashed": "TREATMENT_HASHED", "sealed": "TREATMENT_SEALED"}
)

func pbDuration(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	return fmt.Sprintf("%ds", d/time.Second)
}

// lists are the kinds the registry rows do not say enough of: scopeEither and opaquePayload, or a test's own.
type lists struct {
	either, opaque map[string]string
}

var realLists = lists{either: scopeEither, opaque: opaquePayload}

// declare maps one row of the registry onto a kind of the block. messages holds the full names of the messages of the descriptor set.
func declare(k kind, messages map[string]bool, l lists) (declaredKind, error) {
	d := declaredKind{
		Name: k.Name, Segment: k.Segment,
		Class: classEnum[k.Class], Treatment: treatmentEnum[k.Treatment],
		Indexes: slices.Clone(k.Indexes), Watchable: k.Watched, SelfScoped: k.SelfScoped && !ownIDsByTheHost[k.Name],
	}
	switch {
	case k.Scope == "boundary":
		d.Scope = "SCOPE_SCOPE"
	case l.either[k.Name] != "":
		d.Scope = "SCOPE_EITHER"
	default:
		d.Scope = "SCOPE_TENANT"
	}
	if _, ok := l.either[k.Name]; ok && k.Scope != "boundary+tenant" {
		return d, fmt.Errorf("%s: scopeEither lists a kind whose scope is %s, not boundary+tenant", k.Name, k.Scope)
	}
	if k.Class == "durable" || k.Class == "temp" {
		// A default that is prose in the registry is left out: the kind declares its maximum only, and its writer always names a
		// TTL (ADR 0066).
		if k.TTLDefaultStated {
			d.TTLDefault = pbDuration(k.TTLDefault)
		}
		d.TTLMax = pbDuration(k.TTLMax)
		d.LeaseHold = pbDuration(k.LeaseHold)
	}
	_, opaque := l.opaque[k.Name]
	if opaque && k.Class != "config" {
		return d, fmt.Errorf("%s: opaquePayload lists a %s kind; only a config kind has a payload form", k.Name, k.Class)
	}
	if k.Class == "config" {
		if opaque {
			d.Payload = "PAYLOAD_FORM_OPAQUE"
		} else {
			d.Payload = "PAYLOAD_FORM_ITEMS"
			if m := configPackage + "." + k.Name; messages[m] {
				d.Message = m
			}
		}
	}
	return d, nil
}

// declarations returns the declaration of each product that owns kinds, sluis's first, each with its kinds in registry order.
func declarations(m *model, messages map[string]bool, l lists) ([]declaration, error) {
	var errs []error
	byOwner := map[string]*declaration{}
	var order []string
	for _, k := range m.kinds {
		owner := k.OwnedBy
		if owner == "" {
			owner = sluisDeclaration
		}
		if byOwner[owner] == nil {
			byOwner[owner] = &declaration{Name: owner}
			order = append(order, owner)
		}
		d, err := declare(k, messages, l)
		if err != nil {
			errs = append(errs, err)
		}
		byOwner[owner].Kinds = append(byOwner[owner].Kinds, d)
	}
	for _, list := range []map[string]string{l.either, l.opaque} {
		for _, name := range sortedKeys(list) {
			if !slices.ContainsFunc(m.kinds, func(k kind) bool { return k.Name == name }) {
				errs = append(errs, fmt.Errorf("%s is listed for the declaration but is not a kind of the registry", name))
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	// sluis's own declaration first, then the others in the order of their first kind.
	out := make([]declaration, 0, len(order))
	if d := byOwner[sluisDeclaration]; d != nil {
		out = append(out, *d)
	}
	for _, o := range order {
		if o != sluisDeclaration {
			out = append(out, *byOwner[o])
		}
	}
	return out, nil
}

// emitDeclaration writes one declaration as JSON, one kind per block, in a stable order.
func emitDeclaration(d declaration) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// buildDescriptors runs `buf build` over the config messages: a FileDescriptorSet of configProto and every file it imports, with no
// source info, as atoom's `KindDeclaration.message_descriptors` takes it (record 0032).
func buildDescriptors(root string) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "registry-descriptors")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	out := filepath.Join(tmp, descriptorFile)
	cmd := exec.Command("buf", "build", ".", "--path", configProto, "--as-file-descriptor-set", "--exclude-source-info", "-o", out) //nolint:gosec // a fixed tool and the repository root
	cmd.Dir = root
	if msg, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("buf build: %w\n%s", err, msg)
	}
	return os.ReadFile(out) //nolint:gosec // the file made above
}

// messagesOf lists the full names of the top-level messages of the config package in a descriptor set.
func messagesOf(raw []byte) (map[string]bool, error) {
	var set descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("the descriptor set: %w", err)
	}
	out := map[string]bool{}
	for _, f := range set.GetFile() {
		if f.GetPackage() != configPackage {
			continue
		}
		for _, msg := range f.GetMessageType() {
			out[configPackage+"."+msg.GetName()] = true
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the descriptor set holds no message of %s", configPackage)
	}
	return out, nil
}

// declarationFiles returns every file of the declarations by its path below the repository root: the descriptor set and one JSON
// file per declaration, named by it.
func declarationFiles(root string, m *model) (map[string][]byte, error) {
	raw, err := buildDescriptors(root)
	if err != nil {
		return nil, err
	}
	messages, err := messagesOf(raw)
	if err != nil {
		return nil, err
	}
	decls, err := declarations(m, messages, realLists)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{filepath.Join(declarationDir, descriptorFile): raw}
	for _, d := range decls {
		src, err := emitDeclaration(d)
		if err != nil {
			return nil, err
		}
		out[filepath.Join(declarationDir, d.Name+".json")] = src
	}
	return out, nil
}
