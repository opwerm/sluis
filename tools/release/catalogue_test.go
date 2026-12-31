package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func catalogueDist(t *testing.T, doc string) string {
	t.Helper()
	_, dist := release(t, nil)
	if doc != "" {
		if err := os.WriteFile(filepath.Join(dist, CatalogueFile), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dist
}

func goodCatalogue(release string) string {
	return `{"default": {"release": "` + release + `", "actions": ["key.start"], "policy": 1, "schemas": [{"name": "defs.schema.json", "json": "{}"}]}}` + "\n"
}

// verifies: REQ-AUDIT-147
func TestTheReleaseNeedsItsOwnAuditCatalogue(t *testing.T) {
	if p := CheckCatalogue(catalogueDist(t, goodCatalogue(version)), ""); len(p) != 0 {
		t.Fatalf("a catalogue for the release was refused: %v", p)
	}
	item := func(members string) string { return `{"default": {"release": "` + version + `"` + members + "}}" }
	for name, c := range map[string]struct{ doc, want string }{
		"none":                     {"", "no audit catalogue"},
		"another release":          {goodCatalogue("0.0.0"), "the writer would refuse"},
		"the next release":         {goodCatalogue("2.0.0-alpha.2"), "the writer would refuse"},
		"no actions":               {item(`, "schemas": [{"name": "a", "json": "{}"}]`), "lists no action"},
		"no schemas":               {item(`, "actions": ["key.start"]`), "no schema"},
		"a schema without text":    {item(`, "actions": ["key.start"], "schemas": [{"name": "a"}]`), "no name or no text"},
		"another item":             {`{"other": {"release": "` + version + `"}}`, "no item `default`"},
		"two items":                {`{"default": {"release": "` + version + `"}, "x": {"release": "1.0.0"}}`, "want the one item"},
		"an item twice":            {`{"default": {"release": "` + version + `"}, "default": {"release": "1.0.0"}}`, "twice in one object"},
		"an unknown field":         {item(`, "actions": ["key.start"], "colour": "red"`), "unknown field"},
		"not json":                 {`{"default": [`, "audit-catalogue.json"},
		"the YAML of old":          {"default:\n  release: " + version + "\n", "audit-catalogue.json"},
		"data after the document":  {goodCatalogue(version) + "{}", "data after the JSON value"},
		"an empty action":          {item(`, "actions": ["key.start", ""], "schemas": [{"name": "a", "json": "{}"}]`), "empty name"},
		"a schema that is no JSON": {item(`, "actions": ["key.start"], "schemas": [{"name": "a", "json": "not json"}]`), "not plain JSON"},
		"a schema twice":           {item(`, "actions": ["key.start"], "schemas": [{"name": "a", "json": "{}"}, {"name": "a", "json": "{}"}]`), "twice"},
	} {
		t.Run(name, func(t *testing.T) {
			p := CheckCatalogue(catalogueDist(t, c.doc), "")
			if !strings.Contains(strings.Join(p, "\n"), c.want) {
				t.Errorf("problems %v do not say %q", p, c.want)
			}
		})
	}
}

// SHA256SUMS must list the catalogue like the list of images: it is a file of the release that the operator signs.
// verifies: REQ-AUDIT-147
func TestSumsRequireTheCatalogue(t *testing.T) {
	c, _ := imagesRelease(t, imageOpts{}, nil)
	for n, b := range map[string]string{"release-images.txt": "x\n", "actor-key.sbom.spdx.json": "{}", CatalogueFile: goodCatalogue(version), TrialFile(version): "trial\n"} {
		if err := os.WriteFile(filepath.Join(c.Dist, n), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := AddSums(c.Dist, []string{"release-images.txt", "actor-key.sbom.spdx.json", TrialFile(version)}); err != nil {
		t.Fatal(err)
	}
	if p := CheckSums(c.ImagesPath, c.Dist, false); !strings.Contains(strings.Join(p, "\n"), "does not list "+CatalogueFile) {
		t.Fatalf("SHA256SUMS without the catalogue passed: %v", p)
	}
	if err := AddSums(c.Dist, []string{CatalogueFile}); err != nil {
		t.Fatal(err)
	}
	if p := CheckSums(c.ImagesPath, c.Dist, false); len(p) != 0 {
		t.Fatalf("after: %v", p)
	}
	if p := checkDist(filepath.Join(filepath.Dir(c.Dist), ".goreleaser.yaml"), c.Dist, true, ""); len(p) != 0 {
		t.Errorf("check-dist with the catalogue in SHA256SUMS: %v", p)
	}
}

// treeFixture is a tagged tree with the action table and the committed schemas; a catalogue made from it passes, and an altered one
// does not.
func treeFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(tablePath, "actions:\n  - name: key.start\n  - name: key.stop\n")
	write(localCataloguePath, treeCatalogue("0.0.0", nil))
	write(schemaDir+"/defs.schema.json", "{\n \"type\": \"object\"\n}\n")
	write(schemaDir+"/key.start.schema.json", "{\"title\": \"start\", \"n\": 1}")
	write(schemaDir+"/key.stop.schema.json", "{\n \"title\": \"stop\"\n}")
	return root
}

func treeCatalogue(release string, mutate func(*catItem)) string {
	policy := 1
	it := catItem{Release: release, Actions: []string{"key.start", "key.stop"}, Policy: &policy, Schemas: []catSchema{
		{Name: "defs.schema.json", JSON: `{"type":"object"}`},
		{Name: "key.start.schema.json", JSON: `{"n":1,"title":"start"}`},
		{Name: "key.stop.schema.json", JSON: `{"title":"stop"}`},
	}}
	if mutate != nil {
		mutate(&it)
	}
	b, err := json.MarshalIndent(map[string]catItem{"default": it}, "", "  ")
	if err != nil {
		panic(err)
	}
	return string(b) + "\n"
}

// The privileged job does not trust the file the build made: it must be the catalogue of the tagged tree.
func TestTheCatalogueMustBeTheCatalogueOfTheTaggedTree(t *testing.T) {
	root := treeFixture(t)
	if p := CheckCatalogue(catalogueDist(t, treeCatalogue(version, nil)), root); len(p) != 0 {
		t.Fatalf("the catalogue of the tree was refused: %v", p)
	}
	for name, c := range map[string]struct {
		mutate func(*catItem)
		want   string
	}{
		"a schema changed":  {func(c *catItem) { c.Schemas[2].JSON = `{"title":"stopped"}` }, "is not the schema of the tree"},
		"a schema loosened": {func(c *catItem) { c.Schemas[0].JSON = `{}` }, "is not the schema of the tree"},
		"a schema dropped":  {func(c *catItem) { c.Schemas = c.Schemas[:2] }, "lacks the schema key.stop.schema.json"},
		"a schema added": {func(c *catItem) {
			c.Schemas = append(c.Schemas, catSchema{Name: "extra.schema.json", JSON: `{}`})
		}, "which the tree does not"},
		"an action added":      {func(c *catItem) { c.Actions = append(c.Actions, "key.evil") }, "not the actions of"},
		"an action dropped":    {func(c *catItem) { c.Actions = c.Actions[:1] }, "not the actions of"},
		"actions out of order": {func(c *catItem) { c.Actions = []string{"key.stop", "key.start"} }, "not the actions of"},
	} {
		t.Run(name, func(t *testing.T) {
			p := CheckCatalogue(catalogueDist(t, treeCatalogue(version, c.mutate)), root)
			if !strings.Contains(strings.Join(p, "\n"), c.want) {
				t.Errorf("problems %v do not say %q", p, c.want)
			}
		})
	}
	// The real generator's output passes against the real tree.
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	dist := catalogueDist(t, "")
	cmd := exec.Command("go", "run", "./tools/gen/audit", "-catalogue", filepath.Join(dist, CatalogueFile), "-release", version) //nolint:gosec // this repository's own generator
	cmd.Dir = repo
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("tools/gen/audit: %v: %s", err, out)
	}
	if p := CheckCatalogue(dist, repo); len(p) != 0 {
		t.Fatalf("the generator's catalogue is not the catalogue of its own tree: %v", p)
	}
}

// Before sums-add, SHA256SUMS lists what GoReleaser made; a line for what only the release job makes is a build that lies, and it
// is refused before anything is pushed.
func TestCheckDistRefusesTheReleaseJobsFilesInTheBuildsSums(t *testing.T) {
	for _, name := range []string{CatalogueFile, "release-images.txt", "actor-key.sbom.spdx.json"} {
		cfg, dist := release(t, nil)
		if err := os.WriteFile(filepath.Join(dist, name), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := AddSums(dist, []string{name}); err != nil {
			t.Fatal(err)
		}
		if p := CheckDist(cfg, dist); !strings.Contains(strings.Join(p, "\n"), "SHA256SUMS lists "+name) {
			t.Errorf("%s: the build's sums with a file of the release job passed: %v", name, p)
		}
		if p := checkDist(cfg, dist, true, ""); len(p) != 0 {
			t.Errorf("%s: after sums-add it is refused: %v", name, p)
		}
	}
}

// The writer reads the document as config and refuses what it does not understand at its start, so what is read here is read as
// strictly: one JSON document, no key twice, no field that is not declared, a policy version, and plain JSON in each schema.
func TestTheCatalogueIsReadAsStrictlyAsTheWriterReadsIt(t *testing.T) {
	root := treeFixture(t)
	good := treeCatalogue(version, nil)
	for name, c := range map[string]struct{ doc, want string }{
		"no policy":               {treeCatalogue(version, func(c *catItem) { c.Policy = nil }), "no policy version"},
		"another policy":          {strings.Replace(good, `"policy": 1`, `"policy": 7`, 1), "policy version of the catalogue is not the tree's"},
		"an extra field":          {strings.Replace(good, `"policy": 1,`, `"policy": 1, "note": "hello",`, 1), `unknown field "note"`},
		"an extra top-level item": {strings.TrimSuffix(good, "}\n") + `, "other": {"release": "1.0.0"}}`, "want the one item"},
		"an item twice":           {strings.TrimSuffix(good, "}\n") + `, "default": {"release": "9.9.9"}}`, "twice in one object"},
		"a second document":       {good + good, "data after the JSON value"},
		"a comment":               {"// the catalogue\n" + good, CatalogueFile},
		"the YAML of old":         {"default:\n  release: " + version + "\n  policy: 1\n", CatalogueFile},
		"a JSON duplicate key":    {strings.Replace(good, `{\"type\":\"object\"}`, `{\"type\":\"evil\",\"type\":\"object\"}`, 1), "twice in one object"},
		"data after the JSON":     {strings.Replace(good, `{\"type\":\"object\"}`, `{\"type\":\"object\"} {}`, 1), "data after"},
		"a longer number":         {strings.Replace(good, `\"n\":1,`, `\"n\":1.00000000000000001,`, 1), "is not the schema of the tree"},
		"another actions list":    {treeCatalogue(version, func(c *catItem) { c.Actions = append(c.Actions, "key.evil") }), "not the actions of"},
	} {
		t.Run(name, func(t *testing.T) {
			if c.doc == good {
				t.Fatal("the case changes nothing")
			}
			p := CheckCatalogue(catalogueDist(t, c.doc), root)
			if !strings.Contains(strings.Join(p, "\n"), c.want) {
				t.Errorf("problems %v do not say %q", p, c.want)
			}
		})
	}
	// Plain JSON numbers stay what they say: 9007199254740991.4 is not 9007199254740991.
	a, errA := parseJSON(`{"n":9007199254740991.4}`)
	b, errB := parseJSON(`{"n":9007199254740991}`)
	if errA != nil || errB != nil || reflect.DeepEqual(a, b) {
		t.Errorf("two different numbers compare equal: %v %v", errA, errB)
	}
}
