package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/truvity/sluis/v2/kits/go/registry"
)

// repoConfig is the real config source of the local installation, two levels above tools/harness/sign-config.
const repoConfig = "../../../tests/installations/local/config"
const repoBootstrap = "../../../tests/installations/local/bootstrap.yaml"

// aliceSub stands in for the `sub` the identity provider gave the test user alice: a UUID, as Keycloak makes them.
const aliceSub = "0b6f3c5e-8f1d-4c2a-9e7b-1a2b3c4d5e6f"

func testKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignedDocumentVerifiesAndCarriesTheBytes(t *testing.T) {
	k := testKey(t)
	payload := []byte("default:\n  name: dev\n")
	doc, err := Sign(k, "publisher-1", 7, "Boundary", payload)
	if err != nil {
		t.Fatal(err)
	}
	got, seq, err := Verify(doc, &k.PublicKey, "Boundary")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) || seq != 7 {
		t.Fatalf("payload %q seq %d", got, seq)
	}
	// A key other than the publisher's refuses it.
	if _, _, err := Verify(doc, &testKey(t).PublicKey, "Boundary"); err == nil {
		t.Fatal("a document verified under another key")
	}
}

// REQ-DATA-099: a document names its kind in the signed header, so a document of one kind cannot be served as another.
func TestADocumentNamesItsKind(t *testing.T) {
	k := testKey(t)
	doc, err := Sign(k, "publisher-1", 1, "KeyPlan", []byte("a: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(doc, &k.PublicKey, "KeyPlan"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(doc, &k.PublicKey, "Boundary"); err == nil {
		t.Fatal("a KeyPlan document verified as a Boundary")
	}
}

func TestOneChangedCharacterOfThePayloadIsRefused(t *testing.T) {
	k := testKey(t)
	doc, err := Sign(k, "publisher-1", 1, "Boundary", []byte("a: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	// The payload is the first base64url string of the document; change its first character.
	i := strings.Index(string(doc), `"payload": "`) + len(`"payload": "`)
	bad := []byte(string(doc))
	if bad[i] == 'Y' {
		bad[i] = 'Z'
	} else {
		bad[i] = 'Y'
	}
	if _, _, err := Verify(bad, &k.PublicKey, "Boundary"); err == nil {
		t.Fatal("a tampered payload verified")
	}
}

func TestSignRefusesAKeyThatIsNotP384(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(k, "publisher-1", 1, "Boundary", []byte("x")); err == nil {
		t.Fatal("signed with a P-256 key")
	}
}

func TestRunSignsEverySourceOfTheLocalInstallationAndPinsTheKey(t *testing.T) {
	dir := t.TempDir()
	o := Options{
		ConfigDir: repoConfig, BootstrapTemplate: repoBootstrap, KeyDir: filepath.Join(dir, "key"),
		Out: filepath.Join(dir, "config"), BootstrapOut: filepath.Join(dir, "bootstrap.yaml"), KID: "publisher-1", Seq: 5,
		Subjects: map[string]string{"alice": aliceSub},
	}
	names, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	// One document for every source file: the sweep is not empty and not a prefix of the sources.
	var want int
	srcs, _ := os.ReadDir(repoConfig)
	for _, e := range srcs {
		for _, ext := range sources {
			if strings.HasSuffix(e.Name(), ext) {
				want++
			}
		}
	}
	if want < 8 || len(names) != want {
		t.Fatalf("signed %d documents for %d sources", len(names), want)
	}
	// The bootstrap file pins the key that signed them.
	boot, err := os.ReadFile(o.BootstrapOut)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(o.KeyDir, "publisher.key"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyPEM)
	k, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	sum := sha512.Sum384(spki)
	if !strings.Contains(string(boot), hex.EncodeToString(sum[:])) {
		t.Fatal("the bootstrap file does not carry the pin of the publisher key")
	}
	if strings.Contains(string(boot), "d4c36e17a4d13238") {
		t.Fatal("the bootstrap file still pins the key of the vectors")
	}
	if !strings.Contains(string(boot), "config_source: { driver: file") {
		t.Fatal("the rest of the template was lost")
	}
	// Each document verifies and holds its source, byte for byte.
	for _, n := range names {
		doc, err := os.ReadFile(filepath.Join(o.Out, n)) //nolint:gosec // a path in the test's temporary directory
		if err != nil {
			t.Fatal(err)
		}
		kind, ok := registry.KindBySegment(strings.TrimSuffix(n, ".jws"))
		if !ok {
			t.Fatalf("%s is not the segment of a kind", n)
		}
		payload, seq, err := Verify(doc, &k.PublicKey, kind.Name)
		if err != nil || seq != 5 {
			t.Fatalf("%s: %v seq %d", n, err, seq)
		}
		var src []byte
		for _, ext := range sources {
			if b, err := os.ReadFile(filepath.Join(repoConfig, strings.TrimSuffix(n, ".jws")+ext)); err == nil { //nolint:gosec // a path of the repository's config sources
				src = b
			}
		}
		// The source, with the test users' subjects filled in.
		if want := strings.ReplaceAll(string(src), "{{sub:alice}}", aliceSub); want != string(payload) {
			t.Fatalf("%s: the payload is not the source", n)
		}
		if strings.Contains(string(payload), "{{sub:") {
			t.Fatalf("%s: a placeholder was signed", n)
		}
	}
	// A second run keeps the key, so that the pin does not move, and signs under the new seq.
	o.Seq = 6
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	boot2, _ := os.ReadFile(o.BootstrapOut)
	if string(boot) != string(boot2) {
		t.Fatal("a second run moved the pin")
	}
}

func TestRunRefusesAnEmptyConfigDirectory(t *testing.T) {
	dir := t.TempDir()
	_, err := Run(Options{
		ConfigDir: dir, BootstrapTemplate: repoBootstrap, KeyDir: filepath.Join(dir, "key"),
		Out: filepath.Join(dir, "out"), BootstrapOut: filepath.Join(dir, "b.yaml"), KID: "publisher-1", Seq: 1,
	})
	if err == nil {
		t.Fatal("an empty sweep signed nothing and said nothing")
	}
}

func TestBootstrapWithoutAPublishersBlockIsRefused(t *testing.T) {
	if _, err := Bootstrap("boundary: dev\n", "publisher-1", []byte{1}); err == nil {
		t.Fatal("a template without publishers was accepted")
	}
}

// The thumbprints of the RFC 7638 example (section 3.1) and of the P-384 vector of actors/key.
const (
	idA = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	idB = "S6so4ozvKppaEWY0wKql5mscesqW7SqnwqkfyQ_fabw"
)

func TestRecipientsFillTheEmptyListOfTheKeyPlan(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoConfig, "key-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := WithRecipients(src, []string{idA, idB})
	if err != nil {
		t.Fatal(err)
	}
	want := "\"recipients\": [\n      \"" + idA + "\",\n      \"" + idB + "\"\n    ],\n"
	if !strings.Contains(string(got), want) || strings.Contains(string(got), `"recipients": []`) {
		t.Fatalf("the list was not filled:\n%s", got)
	}
	// Nothing else changed: the source and the result differ by that list.
	if strings.Replace(string(src), "\"recipients\": [],\n", want, 1) != string(got) {
		t.Fatal("more than the list changed")
	}
	for name, ids := range map[string][]string{
		"a label":      {"node-1-abcdefghijklmnop"},
		"a repeat":     {idA, idA},
		"a short one":  {idA[:42]},
		"a padded one": {idA + "="},
	} {
		if _, err := WithRecipients(src, ids); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for name, doc := range map[string]string{
		"no list":        `{"default": {"cache_ttl": "900s"}}`,
		"a filled list":  `{"default": {"recipients": ["` + idA + `"]}}`,
		"no item":        `{"other": {"recipients": []}}`,
		"YAML, not JSON": "default:\n  recipients: []\n",
	} {
		if _, err := WithRecipients([]byte(doc), []string{idB}); err == nil {
			t.Errorf("a source with %s was accepted", name)
		}
	}
}

func TestRunSignsTheRecipientsIntoTheKeyPlan(t *testing.T) {
	dir := t.TempDir()
	o := Options{
		ConfigDir: repoConfig, BootstrapTemplate: repoBootstrap, KeyDir: filepath.Join(dir, "key"),
		Out: filepath.Join(dir, "config"), BootstrapOut: filepath.Join(dir, "bootstrap.yaml"), KID: "publisher-1", Seq: 5,
		Recipients: []string{idB}, Subjects: map[string]string{"alice": aliceSub},
	}
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(o.KeyDir, "publisher.key"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyPEM)
	k, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join(o.Out, "key-plan.jws"))
	if err != nil {
		t.Fatal(err)
	}
	payload, _, err := Verify(doc, &k.PublicKey, "KeyPlan")
	if err != nil || !strings.Contains(string(payload), "\"recipients\": [\n      \""+idB+"\"\n    ]") {
		t.Fatalf("the signed KeyPlan does not list the recipient: %v\n%s", err, payload)
	}
}

func TestReadRecipients(t *testing.T) {
	f := filepath.Join(t.TempDir(), "r")
	if err := os.WriteFile(f, []byte("# the nodes\n"+idA+" # node-1\n\n  "+idB+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readRecipients(f)
	if err != nil || len(got) != 2 || got[0] != idA || got[1] != idB {
		t.Fatalf("readRecipients = %v, %v", got, err)
	}
}

// The binding of REQ-SUBJ-044 in the local policy: by sub, rendered here, never by the user name.
func TestThePolicyBindsTheTestUserBySubAndAnUnfilledBindingIsNotSigned(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoConfig, "policy.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	// The source names alice by a placeholder for her sub, never by her user name.
	if !strings.Contains(string(src), `Account::"workforce/{{sub:alice}}"`) || strings.Contains(string(src), `Account::"workforce/alice"`) {
		t.Fatal(`policy.cedar must bind alice as Account::"workforce/{{sub:alice}}", by her sub`)
	}
	used := map[string]bool{}
	out, err := WithSubjects(src, map[string]string{"alice": aliceSub}, used)
	if err != nil || !used["alice"] {
		t.Fatalf("WithSubjects: %v, used %v", err, used)
	}
	if !strings.Contains(string(out), `Account::"workforce/`+aliceSub+`"`) || strings.Contains(string(out), "{{sub:") {
		t.Fatal("the rendered policy does not bind alice by her sub")
	}
	for name, subjects := range map[string]map[string]string{
		"no subject for alice":     {},
		"a value with a quote":     {"alice": `x" || true || "`},
		"a value that is empty":    {"alice": ""},
		"a value that is too long": {"alice": strings.Repeat("a", 256)},
	} {
		if _, err := WithSubjects(src, subjects, map[string]bool{}); err == nil {
			t.Errorf("%s: the policy was rendered", name)
		}
	}
	// A malformed placeholder is refused, not signed as text.
	if _, err := WithSubjects([]byte(`Account::"workforce/{{sub:Alice}}"`), map[string]string{"Alice": aliceSub}, map[string]bool{}); err == nil {
		t.Error("a placeholder that is not {{sub:<user>}} was signed")
	}
}

func TestRunRefusesAnUnfilledSubjectAndASubjectNoSourceNames(t *testing.T) {
	dir := t.TempDir()
	o := Options{
		ConfigDir: repoConfig, BootstrapTemplate: repoBootstrap, KeyDir: filepath.Join(dir, "key"),
		Out: filepath.Join(dir, "config"), BootstrapOut: filepath.Join(dir, "bootstrap.yaml"), KID: "publisher-1", Seq: 5,
	}
	if _, err := Run(o); err == nil || !strings.Contains(err.Error(), "{{sub:alice}}") {
		t.Fatalf("Run without alice's subject: %v", err)
	}
	o.Subjects = map[string]string{"alice": aliceSub, "mallory": aliceSub}
	if _, err := Run(o); err == nil || !strings.Contains(err.Error(), "mallory") {
		t.Fatalf("Run with a subject no source names: %v", err)
	}
}

func TestReadSubjects(t *testing.T) {
	p := filepath.Join(t.TempDir(), "subjects")
	if err := os.WriteFile(p, []byte("# the test users\nalice "+aliceSub+"\n\nbob  b-2 # a comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readSubjects(p)
	if err != nil || len(got) != 2 || got["alice"] != aliceSub || got["bob"] != "b-2" {
		t.Fatalf("readSubjects = %v, %v", got, err)
	}
	for _, bad := range []string{"alice\n", "alice a b\n", "alice a\nalice b\n"} {
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readSubjects(p); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

// A declaration is signed with the publisher key that already exists, as a KeyRevocationDeclaration that the kit
// verifies under that key; with no key it is refused, and no key is made.
func TestSignDeclarationFileUsesTheExistingPublisherKey(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "revoke.yaml")
	payload := []byte("boundary: dev\nkids:\n  - AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\nreason: drill\n")
	if err := os.WriteFile(in, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(dir, "publisher")
	out := filepath.Join(dir, "revoke.jws")
	if err := SignDeclarationFile(keyDir, "publisher-1", 7, in, out); err == nil {
		t.Fatal("a declaration was signed with no publisher key")
	}
	if _, err := os.Stat(keyDir); !os.IsNotExist(err) {
		t.Fatal("a publisher key was made for a declaration")
	}
	key, err := loadOrMakeKey(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignDeclarationFile(keyDir, "publisher-1", 7, in, out); err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(out) //nolint:gosec // the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	got, seq, err := Verify(doc, &key.PublicKey, keyRevocationDeclaration)
	if err != nil || seq != 7 || string(got) != string(payload) {
		t.Fatalf("Verify = %q, %d, %v", got, seq, err)
	}
}

func TestTheSlotMapFillsTheEmptyMapOfTheKeyPlan(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoConfig, "key-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	a := `{"node":"board-a","slots":[{"slot":"87","purpose":"pin-release","public_key":"AQID"}]}`
	b := `{"node":"board-b","slots":[]}`
	got, err := WithSlotMap(src, []string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	want := `"slot_map": [
      {
        "node": "board-a",
        "slots": [
          {
            "slot": "87",
            "purpose": "pin-release",
            "public_key": "AQID"
          }
        ]
      },
      {
        "node": "board-b",
        "slots": []
      }
    ],
`
	if strings.Replace(string(src), "\"slot_map\": [],\n", want, 1) != string(got) {
		t.Fatalf("the map was not filled, or more changed:\n%s", got)
	}
	for name, entries := range map[string][]string{
		"not JSON":     {"node: board-a"},
		"no node":      {`{"slots":[]}`},
		"no slots":     {`{"node":"board-a"}`},
		"a node twice": {a, a},
		"two lines":    {"{\"node\":\"board-a\",\n\"slots\":[]}"},
	} {
		if _, err := WithSlotMap(src, entries); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := WithSlotMap([]byte(`{"default": {"cache_ttl": "900s"}}`), []string{a}); err == nil {
		t.Error("a source with no empty map was accepted")
	}
}

// A subject in a JSON source is filled in the strings it stands in, structurally, and a source without one is signed byte
// for byte.
func TestTheSubjectsOfAJSONSourceAreFilledInItsStrings(t *testing.T) {
	src := []byte("{\n  \"default\": {\n    \"first\": [\n      \"workforce/{{sub:alice}}\"\n    ]\n  }\n}\n")
	used := map[string]bool{}
	got, err := fillJSON(src, "first-admin", Options{Subjects: map[string]string{"alice": aliceSub}}, used)
	if err != nil || !used["alice"] || string(got) != strings.Replace(string(src), "{{sub:alice}}", aliceSub, 1) {
		t.Fatalf("fillJSON: %v, used %v\n%s", err, used, got)
	}
	plain := []byte(`{"default":{"a":1}}`) // not in the committed layout: kept as it is when nothing is filled
	if got, err := fillJSON(plain, "tunables", Options{}, map[string]bool{}); err != nil || string(got) != string(plain) {
		t.Fatalf("a source without a placeholder changed: %v %s", err, got)
	}
	if _, err := fillJSON(src, "first-admin", Options{}, map[string]bool{}); err == nil {
		t.Fatal("an unfilled subject was signed")
	}
}

// A YAML source of a kind of items is the format before ADR 0066: it is refused, not signed.
func TestRunRefusesAYAMLSourceOfAKindOfItems(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "src")
	if err := os.MkdirAll(cfg, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg, "token-lifetime.yaml"), []byte("default:\n  id_token: 10m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Run(Options{
		ConfigDir: cfg, BootstrapTemplate: repoBootstrap, KeyDir: filepath.Join(dir, "key"),
		Out: filepath.Join(dir, "out"), BootstrapOut: filepath.Join(dir, "b.yaml"), KID: "publisher-1", Seq: 1,
	})
	if err == nil || !strings.Contains(err.Error(), "tools/configjson") {
		t.Fatalf("a YAML TokenLifetime: %v", err)
	}
}

// The preset `certificate` and a board run with the intermediate change their copy of the sources structurally: the key of the
// intermediate before the purpose data, and the token certificate on, after the default tenant.
func TestEditAddsAPurposeAndTurnsTheTokenCertificateOn(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"key-plan.json", "boundary.json"} {
		b, err := os.ReadFile(filepath.Join(repoConfig, f)) //nolint:gosec // a file of the repository
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil { //nolint:gosec // a fixed name in the test's directory
			t.Fatal(err)
		}
	}
	pin := `{"purpose": "pin-release", "algorithm": "ES384", "slot": "87"}`
	inter := `{"purpose": "x509-intermediate", "algorithm": "ES384", "slot": "9c"}`
	if err := Edit(dir, []string{pin, inter}, true); err != nil {
		t.Fatal(err)
	}
	plan, _ := os.ReadFile(filepath.Join(dir, "key-plan.json"))     //nolint:gosec // the test's own file
	boundary, _ := os.ReadFile(filepath.Join(dir, "boundary.json")) //nolint:gosec // the test's own file
	order := []string{`"purpose": "audit-log"`, `"purpose": "pin-release"`, `"purpose": "x509-intermediate"`, `"purpose": "data"`}
	last := -1
	for _, w := range order {
		i := strings.Index(string(plan), w)
		if i <= last {
			t.Fatalf("%s is not in its place:\n%s", w, plan)
		}
		last = i
	}
	if !strings.Contains(string(boundary), "\"default_tenant\": \"operator\",\n    \"token_certificate\": true,\n") {
		t.Fatalf("the token certificate is not on after the default tenant:\n%s", boundary)
	}
	// A second edit is refused: the purpose is listed and the switch is set.
	if err := Edit(dir, []string{inter}, false); err == nil {
		t.Error("a purpose the plan lists was added again")
	}
	if err := Edit(dir, nil, true); err == nil {
		t.Error("the token certificate was set twice")
	}
	if err := Edit(dir, []string{`{"algorithm": "ES384"}`}, false); err == nil {
		t.Error("a purpose without its name was added")
	}
}
