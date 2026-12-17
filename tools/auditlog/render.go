// Command auditlog renders the two AuditLog documents of an installation from one source (issue #2000, the owner's
// decision "two kinds, one source"): audit's kind audit.config.v1alpha1.AuditLog (audit record 0023), which audit's writer
// reads, and sluis's own kind sluis.config.v2alpha1.AuditLog, which sluis's writer, indexer, reader and policy read until
// audit's reader replaces them (audit plan step 3). The source is in audit's shape; sluis's document is its projection.
//
//	go -C tools/auditlog run . -write    (just auditlog-gen)
//
// It is a module of its own so that audit's loader, and the atoom release it is built on, are in no other build of sluis.
// The test of this package is the agreement check (just check-auditlog).
package main

import (
	"bytes"
	"encoding/json"
	"errors"

	"google.golang.org/protobuf/encoding/protojson"

	configv1alpha1 "github.com/truvity/audit/config/gen/audit/config/v1alpha1"

	"github.com/truvity/sluis/v2/kits/go/configpayload"
)

// The files of the local installation, from the repository's root.
const (
	sourcePath = "tests/installations/local/audit/audit-log.yaml"
	auditPath  = "tests/installations/local/audit/audit-log.json"
	sluisPath  = "tests/installations/local/config/audit-log.json"
)

// defaultItem is the id of the one item of an AuditLog, in both kinds.
const defaultItem = "default"

// Rendered are the two documents of one source.
type Rendered struct {
	// Audit is the payload of audit's kind: JSON, the members in a fixed order, a newline at the end.
	Audit []byte
	// Sluis is the payload of sluis's kind: JSON in the Protobuf JSON mapping (ADR 0066), as the other sources of sluis's
	// config are written, the members in a fixed order and a newline at the end.
	Sluis []byte
	// Log is the source's item, as audit's message.
	Log *configv1alpha1.AuditLog
}

// Render reads a source and renders both documents. The source is strict YAML (kits/go/configpayload), a mapping with the
// one item `default`, whose members are exactly audit's fields: a member audit does not know is refused here, and the
// rules beyond the fields are audit's loader's, which the test applies.
func Render(source []byte) (*Rendered, error) {
	root, err := configpayload.StrictYAML(source)
	if err != nil {
		return nil, err
	}
	data, err := configpayload.PlainData(root)
	if err != nil {
		return nil, err
	}
	m, ok := data.(map[string]any)
	if !ok || len(m) != 1 || m[defaultItem] == nil {
		return nil, errors.New("the source has exactly one item, default")
	}
	item, err := json.Marshal(m[defaultItem])
	if err != nil {
		return nil, err
	}
	al := &configv1alpha1.AuditLog{}
	if err := protojson.Unmarshal(item, al); err != nil {
		return nil, errors.New("the source's item is not audit's AuditLog: an unknown member or a wrong type")
	}
	var audit bytes.Buffer
	enc := json.NewEncoder(&audit)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	// encoding/json writes the members of a map in the order of their names, so the rendering is stable.
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	sl, err := sluisDocument(al)
	if err != nil {
		return nil, err
	}
	return &Rendered{Audit: audit.Bytes(), Sluis: sl, Log: al}, nil
}

// sluisDocument is the projection of audit's AuditLog on sluis's kind: the project, the lock mode, which audit keeps on the
// bucket, and each log's kind, id and origin. sluis's kind has no scope (the boundary is the scope), no bucket name or
// driver, no products and no retention: those are read by audit's writer only. A signed config payload is JSON and has no
// comment, so the document does not say that it is rendered: it is rendered from ../audit/audit-log.yaml by `just
// auditlog-gen` and is not edited by hand; `just check-auditlog` fails while it differs.
func sluisDocument(al *configv1alpha1.AuditLog) ([]byte, error) {
	type log struct {
		Kind   string `json:"kind"`
		ID     string `json:"id"`
		Origin string `json:"origin"`
	}
	type item struct {
		Project  string `json:"project"`
		LockMode string `json:"lock_mode"`
		Logs     []log  `json:"logs"`
	}
	it := item{Project: al.GetProject(), LockMode: al.GetBucket().GetLockMode(), Logs: []log{}}
	for _, l := range al.GetLogs() {
		it.Logs = append(it.Logs, log{Kind: l.GetKind(), ID: l.GetId(), Origin: l.GetOrigin()})
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		Default item `json:"default"`
	}{it}); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
