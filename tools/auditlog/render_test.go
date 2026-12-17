package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/truvity/atoom/policy"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	auditconfig "github.com/truvity/audit/config"
	configv1alpha1 "github.com/truvity/audit/config/gen/audit/config/v1alpha1"

	configv2alpha1 "github.com/truvity/sluis/v2/gen/go/sluis/config/v2alpha1"
	"github.com/truvity/sluis/v2/kits/go/configpayload"
)

const root = "../.."

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path)) //nolint:gosec // a file of the repository
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The rendered documents in the tree are what the source renders: a change to the source, or a hand edit of a rendered
// document, fails until `just auditlog-gen` is run.
func TestTheRenderedAuditLogDocumentsAreTheSources(t *testing.T) {
	if err := run(root, false); err != nil {
		t.Fatal(err)
	}
}

// The document of audit's kind is one that audit's own loader (github.com/truvity/audit/config, record 0023) takes: signed
// with a key made for the test, served by atoom's source/file as `--config-dir` is, verified and checked by the loader, for
// the project and the scope of the source. The rules are audit's; nothing here restates them.
func TestAuditsLoaderTakesTheAuditDocument(t *testing.T) {
	r, err := Render(read(t, sourcePath))
	if err != nil {
		t.Fatal(err)
	}
	got := loadAudit(t, read(t, auditPath), r.Log.GetProject(), r.Log.GetScope())
	if !proto.Equal(got, r.Log) {
		t.Fatal("audit's loader reads another AuditLog than the source holds")
	}
}

// The two documents agree on every field they share, and the scope of audit's document is the boundary's name: the document
// of sluis's kind passes sluis's own schema of the kind and decodes as sluis's message, and the projection is checked field by
// field against what audit's loader read.
func TestTheTwoAuditLogDocumentsAgree(t *testing.T) {
	r, err := Render(read(t, sourcePath))
	if err != nil {
		t.Fatal(err)
	}
	al := loadAudit(t, read(t, auditPath), r.Log.GetProject(), r.Log.GetScope())
	sl := loadSluis(t, read(t, sluisPath))
	if err := agree(al, sl, boundaryName(t)); err != nil {
		t.Fatal(err)
	}
}

// A disagreement in any shared field is found.
func TestADisagreementIsFound(t *testing.T) {
	r, err := Render(read(t, sourcePath))
	if err != nil {
		t.Fatal(err)
	}
	sl := loadSluis(t, read(t, sluisPath))
	cases := map[string]func(a *configv1alpha1.AuditLog, s *configv2alpha1.AuditLog){
		"project":   func(_ *configv1alpha1.AuditLog, s *configv2alpha1.AuditLog) { s.Project = "other" },
		"lock_mode": func(a *configv1alpha1.AuditLog, _ *configv2alpha1.AuditLog) { a.Bucket.LockMode = "compliance" },
		"scope":     func(a *configv1alpha1.AuditLog, _ *configv2alpha1.AuditLog) { a.Scope = "prod" },
		"a log":     func(_ *configv1alpha1.AuditLog, s *configv2alpha1.AuditLog) { s.Logs = s.Logs[:1] },
		"kind":      func(_ *configv1alpha1.AuditLog, s *configv2alpha1.AuditLog) { s.Logs[1].Kind = "audit" },
		"id":        func(a *configv1alpha1.AuditLog, _ *configv2alpha1.AuditLog) { a.Logs[0].Id = "second" },
		"origin": func(_ *configv1alpha1.AuditLog, s *configv2alpha1.AuditLog) {
			s.Logs[0].Origin = strings.Replace(s.Logs[0].Origin, "sluis.local.test", "sluis.boards.test", 1)
		},
	}
	for name, change := range cases {
		a, s := proto.CloneOf(r.Log), proto.CloneOf(sl)
		change(a, s)
		if agree(a, s, boundaryName(t)) == nil {
			t.Errorf("%s: a disagreement is not found", name)
		}
	}
}

// A member that audit's kind does not have, such as sluis's old top-level lock_mode, is refused in the source.
func TestASourceThatIsNotAuditsShapeIsRefused(t *testing.T) {
	for name, src := range map[string]string{
		"lock_mode outside the bucket": "default:\n  project: sluis\n  lock_mode: none\n",
		"camelCase":                    "default:\n  project: sluis\n  bucket: { lockMode: none }\n",
		"two items":                    "default:\n  project: sluis\nsecond:\n  project: sluis\n",
		"no default":                   "other:\n  project: sluis\n",
	} {
		if _, err := Render([]byte(src)); err == nil {
			t.Errorf("%s: the source is taken", name)
		}
	}
}

// agree checks that sluis's document says what audit's says, field by field: the project, the lock mode (audit's on the
// bucket), each log's kind, id and origin in the same order, and audit's scope is the boundary's name.
func agree(a *configv1alpha1.AuditLog, s *configv2alpha1.AuditLog, boundary string) error {
	var errs []error
	if a.GetProject() != s.GetProject() {
		errs = append(errs, errors.New("project differs"))
	}
	if a.GetBucket().GetLockMode() != s.GetLockMode() {
		errs = append(errs, errors.New("bucket.lock_mode differs from sluis's lock_mode"))
	}
	if a.GetScope() != boundary {
		errs = append(errs, errors.New("scope is not the boundary's name"))
	}
	if len(a.GetLogs()) != len(s.GetLogs()) {
		errs = append(errs, errors.New("the number of logs differs"))
	} else {
		for i, l := range a.GetLogs() {
			o := s.GetLogs()[i]
			if l.GetKind() != o.GetKind() || l.GetId() != o.GetId() || l.GetOrigin() != o.GetOrigin() {
				errs = append(errs, fmt.Errorf("logs[%d] differs", i))
			}
		}
	}
	return errors.Join(errs...)
}

// loadAudit signs payload as an AuditLog with a key made for the test and reads it with audit's loader.
func loadAudit(t *testing.T, payload []byte, project, scope string) *configv1alpha1.AuditLog {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, auditconfig.KindAuditLog.Name()+".jws"), sign(t, key, string(auditconfig.KindAuditLog), payload), 0o600); err != nil {
		t.Fatal(err)
	}
	src, stop, err := auditconfig.OpenSource(auditconfig.SourceOptions{ConfigDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	l, err := auditconfig.New(context.Background(), auditconfig.Options{
		Source:     src,
		Publishers: []policy.Publisher{{KID: "test", Key: &key.PublicKey}},
		Kinds:      []auditconfig.Kind{auditconfig.KindAuditLog},
		Project:    project,
		Scope:      scope,
	})
	if err != nil {
		t.Fatalf("audit's loader refuses the document: %v", err)
	}
	return l.Current().AuditLog()
}

// sign makes a signed config document (a JWS in the general serialisation, ES384, the protected header alg, kid, seq and
// kind), the format atoom's policy loader verifies.
func sign(t *testing.T, key *ecdsa.PrivateKey, kind string, payload []byte) []byte {
	t.Helper()
	b64 := base64.RawURLEncoding
	h, err := json.Marshal(map[string]any{"alg": "ES384", "kid": "test", "seq": 1, "kind": kind})
	if err != nil {
		t.Fatal(err)
	}
	protected, p := b64.EncodeToString(h), b64.EncodeToString(payload)
	d := sha512.Sum384([]byte(protected + "." + p))
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	doc, err := json.Marshal(map[string]any{"payload": p, "signatures": []map[string]string{{"protected": protected, "signature": b64.EncodeToString(sig)}}})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// loadSluis reads a payload of sluis's kind as atoom's state block, hosted by store@, does (ADR 0066): JSON in the Protobuf
// JSON mapping, one item `default` read into the message with unknown fields refused; and sluis's schema of the kind, which
// key@'s readers still apply.
func loadSluis(t *testing.T, payload []byte) *configv2alpha1.AuditLog {
	t.Helper()
	root, err := configpayload.StrictYAML(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := configpayload.ValidatePayload("AuditLog", root); err != nil {
		t.Fatalf("sluis's schema of AuditLog refuses the document: %v", err)
	}
	var items map[string]json.RawMessage
	if err := json.Unmarshal(payload, &items); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if len(items) != 1 || items[defaultItem] == nil {
		t.Fatal("the document has not exactly the one item default")
	}
	sl := &configv2alpha1.AuditLog{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(items[defaultItem], sl); err != nil {
		t.Fatal(err)
	}
	return sl
}

// boundaryName is the name of the local installation's boundary, which is its audit scope.
func boundaryName(t *testing.T) string {
	t.Helper()
	var doc map[string]struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(read(t, "tests/installations/local/config/boundary.json"), &doc); err != nil {
		t.Fatal(err)
	}
	name := doc[defaultItem].Name
	if name == "" {
		t.Fatal("the boundary has no name")
	}
	return name
}

// The example of audit's kind on the Audit page (docs/concepts/audit.md) is one that audit's loader takes, so the operator
// note shows a document of the shape that must be signed. Its comment lines are not part of the payload.
func TestTheExampleOnTheAuditPageIsAnAuditLog(t *testing.T) {
	page := string(read(t, "docs/concepts/audit.md"))
	_, rest, ok := strings.Cut(page, "```jsonc\n")
	if !ok {
		t.Fatal("the Audit page has no jsonc example")
	}
	block, _, ok := strings.Cut(rest, "```")
	if !ok {
		t.Fatal("the example is not closed")
	}
	var payload strings.Builder
	for l := range strings.SplitSeq(block, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "//") {
			payload.WriteString(l + "\n")
		}
	}
	al := loadAudit(t, []byte(payload.String()), "example-a", "dev")
	if al.GetBucket().GetLockMode() == "" || len(al.GetProducts()) == 0 {
		t.Fatal("the example has no lock mode on its bucket, or no products")
	}
}
