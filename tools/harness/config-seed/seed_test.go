package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sluis.id/kits/go/configpayload"
)

// repoConfig is the real config source of the local installation, two levels above tools/harness/config-seed.
const repoConfig = "../../../tests/installations/local/config"
const repoBootstrap = "../../../tests/installations/local/bootstrap.yaml"

// aliceSub stands in for the `sub` the identity provider gave the test user alice: a UUID, as Keycloak makes them.
const aliceSub = "0b6f3c5e-8f1d-4c2a-9e7b-1a2b3c4d5e6f"

// bobSub is the same for the test user bob.
const bobSub = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f"

func options(dir string) Options {
	return Options{
		ConfigDir: repoConfig, BootstrapTemplate: repoBootstrap,
		Out: filepath.Join(dir, "config"), BootstrapOut: filepath.Join(dir, "bootstrap.yaml"),
		Subjects: map[string]string{"alice": aliceSub, "bob": bobSub},
	}
}

func TestRunWritesEverySourceOfTheLocalInstallationAsAPlainDocument(t *testing.T) {
	dir := t.TempDir()
	o := options(dir)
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
		t.Fatalf("wrote %d documents for %d sources", len(names), want)
	}
	for _, n := range names {
		doc, err := os.ReadFile(filepath.Join(o.Out, n)) //nolint:gosec // a path in the test's temporary directory
		if err != nil {
			t.Fatal(err)
		}
		// A document is the payload itself: it is not a JWS, and nothing wraps it.
		if configpayload.IsSigned(doc) {
			t.Fatalf("%s: the document is signed", n)
		}
		if err := configpayload.RefuseSigned(doc); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		var src []byte
		for _, ext := range sources {
			if b, err := os.ReadFile(filepath.Join(repoConfig, strings.TrimSuffix(n, ".jws")+ext)); err == nil { //nolint:gosec // a path of the repository's config sources
				src = b
			}
		}
		// The source, with the test users' subjects filled in.
		if want := strings.NewReplacer("{{sub:alice}}", aliceSub, "{{sub:bob}}", bobSub).Replace(string(src)); want != string(doc) {
			t.Fatalf("%s: the document is not the source", n)
		}
		if strings.Contains(string(doc), "{{sub:") {
			t.Fatalf("%s: a placeholder was written", n)
		}
		if fi, err := os.Stat(filepath.Join(o.Out, n)); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s: mode %v, %v", n, fi.Mode(), err)
		}
	}
	// The bootstrap file is a copy of the template: it pins no key.
	boot, err := os.ReadFile(o.BootstrapOut)
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := os.ReadFile(repoBootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if string(boot) != string(tpl) {
		t.Fatal("the bootstrap file is not the template")
	}
	if strings.Contains(string(boot), "publishers") {
		t.Fatal("the bootstrap file pins a key")
	}
	// A second run writes the same documents: nothing moves between runs, there is no sequence.
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		a, _ := os.ReadFile(filepath.Join(o.Out, n)) //nolint:gosec // the test's own file
		if configpayload.IsSigned(a) {
			t.Fatalf("%s: the second run signed", n)
		}
	}
}

func TestRunWithoutABootstrapOutWritesNoBootstrapFile(t *testing.T) {
	dir := t.TempDir()
	o := options(dir)
	o.BootstrapOut = ""
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "bootstrap.yaml")); !os.IsNotExist(err) {
		t.Fatal("a bootstrap file was written")
	}
	o.BootstrapOut = filepath.Join(dir, "bootstrap.yaml")
	o.BootstrapTemplate = ""
	if _, err := Run(o); err == nil {
		t.Fatal("a bootstrap file was written from no template")
	}
}

func TestRunRefusesAnEmptyConfigDirectory(t *testing.T) {
	dir := t.TempDir()
	_, err := Run(Options{ConfigDir: dir, Out: filepath.Join(dir, "out")})
	if err == nil {
		t.Fatal("an empty sweep wrote nothing and said nothing")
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

func TestRunWritesTheRecipientsIntoTheKeyPlan(t *testing.T) {
	dir := t.TempDir()
	o := options(dir)
	o.Recipients = []string{idB}
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join(o.Out, "key-plan.jws"))
	if err != nil {
		t.Fatal(err)
	}
	if configpayload.IsSigned(doc) || !strings.Contains(string(doc), "\"recipients\": [\n      \""+idB+"\"\n    ]") {
		t.Fatalf("the KeyPlan does not list the recipient, or is signed:\n%s", doc)
	}
}

func TestRunWritesTheRecoveryKeysIntoTheKeyPlan(t *testing.T) {
	dir := t.TempDir()
	o := options(dir)
	o.Recipients, o.RecoveryKeys = []string{idB}, []string{olderKey(t)}
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join(o.Out, "key-plan.jws"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "\"recovery_keys\": [\n      \""+o.RecoveryKeys[0]+"\"\n    ]") {
		t.Fatalf("the KeyPlan does not list the recovery key:\n%s", doc)
	}
	k := o.RecoveryKeys[0]
	for name, keys := range map[string][]string{"padded": {k + "="}, "standard base64": {"+/" + k[2:]}, "a repeat": {k, k}, "a short one": {k[:156]}} {
		o.RecoveryKeys = keys
		if _, err := Run(o); err == nil {
			t.Errorf("%s was accepted", name)
		}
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
func TestThePolicyBindsTheTestUserBySubAndAnUnfilledBindingIsNotWritten(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoConfig, "policy.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	// The source names alice by a placeholder for her sub, never by her user name.
	if !strings.Contains(string(src), `Account::"workforce/{{sub:alice}}"`) || strings.Contains(string(src), `Account::"workforce/alice"`) {
		t.Fatal(`policy.cedar must bind alice as Account::"workforce/{{sub:alice}}", by her sub`)
	}
	used := map[string]bool{}
	out, err := WithSubjects(src, map[string]string{"alice": aliceSub, "bob": bobSub}, used)
	if err != nil || !used["alice"] {
		t.Fatalf("WithSubjects: %v, used %v", err, used)
	}
	if !strings.Contains(string(out), `Account::"workforce/`+aliceSub+`"`) || strings.Contains(string(out), "{{sub:") {
		t.Fatal("the rendered policy does not bind alice by her sub")
	}
	for name, subjects := range map[string]map[string]string{
		"no subject for alice":     {"bob": bobSub},
		"a value with a quote":     {"alice": `x" || true || "`, "bob": bobSub},
		"a value that is empty":    {"alice": "", "bob": bobSub},
		"a value that is too long": {"alice": strings.Repeat("a", 256), "bob": bobSub},
	} {
		if _, err := WithSubjects(src, subjects, map[string]bool{}); err == nil {
			t.Errorf("%s: the policy was rendered", name)
		}
	}
	// A malformed placeholder is refused, not written as text.
	if _, err := WithSubjects([]byte(`Account::"workforce/{{sub:Alice}}"`), map[string]string{"Alice": aliceSub}, map[string]bool{}); err == nil {
		t.Error("a placeholder that is not {{sub:<user>}} was written")
	}
}

func TestRunRefusesAnUnfilledSubjectAndASubjectNoSourceNames(t *testing.T) {
	dir := t.TempDir()
	o := options(dir)
	o.Subjects = nil
	if _, err := Run(o); err == nil || !strings.Contains(err.Error(), "{{sub:alice}}") {
		t.Fatalf("Run without alice's subject: %v", err)
	}
	o.Subjects = map[string]string{"alice": aliceSub, "bob": bobSub, "mallory": aliceSub}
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

// A subject in a JSON source is filled in the strings it stands in, structurally, and a source without one is written byte
// for byte.
func TestTheSubjectsOfAJSONSourceAreFilledInItsStrings(t *testing.T) {
	src := []byte("{\n  \"default\": {\n    \"first\": [\n      \"workforce/{{sub:alice}}\"\n    ]\n  }\n}\n")
	used := map[string]bool{}
	got, err := fillJSON(src, "first-admin", Options{Subjects: map[string]string{"alice": aliceSub}}, keyInput{}, nil, used)
	if err != nil || !used["alice"] || string(got) != strings.Replace(string(src), "{{sub:alice}}", aliceSub, 1) {
		t.Fatalf("fillJSON: %v, used %v\n%s", err, used, got)
	}
	plain := []byte(`{"default":{"a":1}}`) // not in the committed layout: kept as it is when nothing is filled
	if got, err := fillJSON(plain, "tunables", Options{}, keyInput{}, nil, map[string]bool{}); err != nil || string(got) != string(plain) {
		t.Fatalf("a source without a placeholder changed: %v %s", err, got)
	}
	if _, err := fillJSON(src, "first-admin", Options{}, keyInput{}, nil, map[string]bool{}); err == nil {
		t.Fatal("an unfilled subject was written")
	}
}

// A YAML source of a kind of items is the format before ADR 0066: it is refused, not written.
func TestRunRefusesAYAMLSourceOfAKindOfItems(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "src")
	if err := os.MkdirAll(cfg, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg, "token-lifetime.yaml"), []byte("default:\n  id_token: 10m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Run(Options{ConfigDir: cfg, Out: filepath.Join(dir, "out")})
	if err == nil || !strings.Contains(err.Error(), "tools/configjson") {
		t.Fatalf("a YAML TokenLifetime: %v", err)
	}
}

// A source that is a JWS is a source of no kind: the harness reads plain sources and writes plain documents, so a signed
// one is never passed on as if it were plain.
func TestRunRefusesASourceThatIsAJWS(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "src")
	if err := os.MkdirAll(cfg, 0o750); err != nil {
		t.Fatal(err)
	}
	signed := `{"payload": "e30", "signatures": [{"protected": "e30", "signature": "AAAA"}]}`
	if err := os.WriteFile(filepath.Join(cfg, "token-lifetime.json"), []byte(signed), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Run(Options{ConfigDir: cfg, Out: filepath.Join(dir, "out")})
	if err == nil || !strings.Contains(err.Error(), "token-lifetime.json") {
		t.Fatalf("a JWS source: %v", err)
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
