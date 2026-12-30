package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func goodSPDX(name, purl string) map[string]any {
	return map[string]any{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": name,
		"documentNamespace": "https://example.test/spdx/" + name,
		"creationInfo":      map[string]any{"created": "2026-11-07T00:00:00Z", "creators": []string{"Organization: Anchore, Inc", "Tool: syft-1.55.0"}},
		"packages": []map[string]any{
			{"SPDXID": "SPDXRef-Package-a", "name": "a", "downloadLocation": "NOASSERTION", "externalRefs": []map[string]string{{"referenceType": "purl", "referenceLocator": purl + "a@1"}}},
			{"SPDXID": "SPDXRef-Package-b", "name": "b", "downloadLocation": "NOASSERTION"},
		},
		"files":         []map[string]string{{"SPDXID": "SPDXRef-File-x"}},
		"relationships": []map[string]string{{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package-a", "relationshipType": "DESCRIBES"}, {"spdxElementId": "SPDXRef-Package-a", "relatedSpdxElement": "SPDXRef-File-x", "relationshipType": "OTHER"}},
	}
}

func raw(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestValidateSPDX(t *testing.T) {
	if p := ValidateSPDX(raw(t, goodSPDX("x", "pkg:cargo/")), "x", "pkg:cargo/"); len(p) != 0 {
		t.Fatalf("a good document has problems: %v", p)
	}
	for name, c := range map[string]struct {
		mutate func(d map[string]any)
		want   string
	}{
		"old version": {func(d map[string]any) { d["spdxVersion"] = "SPDX-2.2" }, "spdxVersion"},
		"licence":     {func(d map[string]any) { d["dataLicense"] = "MIT" }, "dataLicense"},
		"wrong name":  {func(d map[string]any) { d["name"] = "y" }, "name is"},
		"namespace":   {func(d map[string]any) { d["documentNamespace"] = "x" }, "documentNamespace"},
		"no creator": {func(d map[string]any) {
			d["creationInfo"] = map[string]any{"created": "x", "creators": []string{"Person: x"}}
		}, "no creator is syft"},
		"no packages": {func(d map[string]any) { d["packages"] = []any{} }, "no package"},
		"no cargo":    {func(d map[string]any) { d["packages"] = d["packages"].([]map[string]any)[1:] }, "did not record its dependencies"},
		"dangling": {func(d map[string]any) {
			d["relationships"] = []map[string]string{{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-gone", "relationshipType": "DESCRIBES"}}
		}, "names an element"},
		"duplicate id": {func(d map[string]any) { d["packages"].([]map[string]any)[1]["SPDXID"] = "SPDXRef-Package-a" }, "used twice"},
		"no download":  {func(d map[string]any) { d["packages"].([]map[string]any)[1]["downloadLocation"] = "" }, "downloadLocation"},
	} {
		t.Run(name, func(t *testing.T) {
			d := goodSPDX("x", "pkg:cargo/")
			c.mutate(d)
			p := ValidateSPDX(raw(t, d), "x", "pkg:cargo/")
			if !strings.Contains(strings.Join(p, "\n"), c.want) {
				t.Errorf("problems %v do not say %q", p, c.want)
			}
		})
	}
	if p := ValidateSPDX([]byte("{"), "x", ""); len(p) == 0 {
		t.Error("broken JSON passed")
	}
}

// consoleArchive is an archive of the console with pages whose licence texts are the given ones. The executable is one that syft can read
// nothing out of.
func consoleArchive(t *testing.T, dir, licences string) string {
	t.Helper()
	p := filepath.Join(dir, "sluis-actor-console_0.0.0_linux_amd64.tar.gz")
	f, err := os.Create(p) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	tw := tar.NewWriter(zw)
	for _, m := range [][2]string{{"LICENSE", "MIT"}, {"console", "x"}, {"pages/index.html", "<!doctype html>"}, {"pages/third-party-licences.txt", licences}} {
		if err := tw.WriteHeader(&tar.Header{Name: m[0], Mode: 0o644, Size: int64(len(m[1]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(m[1])); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []func() error{tw.Close, zw.Close, f.Close} {
		if err := c(); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

const twoLicences = "@bufbuild/protobuf 2.17.0 ((Apache-2.0 AND BSD-3-Clause))\n\nCopyright\n\n" +
	"================================================================================\n\nreact 19.3.1 (MIT)\n\nMIT License\n\nA text (MIT)\n"

// The script runs with the real syft and jq on an archive with pages: each npm package of the licence texts is in the document.
func TestTheSBOMOfTheConsoleHasTheNpmPackagesOfItsPages(t *testing.T) {
	for _, tool := range []string{"syft", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s on PATH", tool)
		}
	}
	dir := t.TempDir()
	doc := filepath.Join(dir, "document")
	run := func(licences string) (string, error) {
		cmd := exec.Command("bash", mustAbs(t, "sbom-archive.sh"), consoleArchive(t, dir, licences), doc) //nolint:gosec // this repository's script
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run(twoLicences); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, err := os.ReadFile(doc) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	if p := append(ValidateSPDX(b, "sluis-actor-console_0.0.0_linux_amd64", "pkg:npm/"), CheckNpm(b, twoLicences)...); len(p) != 0 {
		t.Errorf("the document has problems: %q", p)
	}
	for _, bad := range []string{"", "MIT License\n", twoLicences + "\n" + strings.Repeat("=", 80) + "\n\nMIT License\n"} {
		if out, err := run(bad); err == nil {
			t.Errorf("licence texts %q pass: %s", bad, out)
		}
	}
}

// npm is a package of an SPDX document, as the script writes one.
func npm(name, version, licence, purl string) map[string]any {
	return map[string]any{"SPDXID": "SPDXRef-" + name, "name": name, "versionInfo": version, "licenseDeclared": licence, "downloadLocation": "NOASSERTION",
		"externalRefs": []map[string]string{{"referenceType": "purl", "referenceLocator": purl}}}
}

func TestAnNpmPackageThatTheSBOMLacksIsAProblem(t *testing.T) {
	protobuf := npm("@bufbuild/protobuf", "2.17.0", "Apache-2.0 AND BSD-3-Clause", "pkg:npm/%40bufbuild/protobuf@2.17.0")
	react := npm("react", "19.3.1", "MIT", "pkg:npm/react@19.3.1")
	for name, c := range map[string]struct {
		has  []map[string]any
		want string
	}{
		"all":             {[]map[string]any{protobuf, react}, ""},
		"one missing":     {[]map[string]any{protobuf}, "lacks pkg:npm/react@19.3.1"},
		"another version": {[]map[string]any{protobuf, npm("react", "18.0.0", "MIT", "pkg:npm/react@18.0.0")}, "lacks pkg:npm/react@19.3.1"},
		"another licence": {[]map[string]any{protobuf, npm("react", "19.3.1", "NOASSERTION", "pkg:npm/react@19.3.1")}, `under "NOASSERTION"`},
		"one too many":    {[]map[string]any{protobuf, react, npm("left-pad", "1.0.0", "MIT", "pkg:npm/left-pad@1.0.0")}, "has pkg:npm/left-pad@1.0.0"},
	} {
		d := goodSPDX("x", "pkg:cargo/")
		d["packages"] = append(d["packages"].([]map[string]any), c.has...)
		got := strings.Join(CheckNpm(raw(t, d), twoLicences), "\n")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: the problems are %q, want %q", name, got, c.want)
		}
	}
	if p := CheckNpm(raw(t, goodSPDX("x", "pkg:cargo/")), "nothing to read"); len(p) == 0 {
		t.Error("licence texts that name no package pass")
	}
}

// check-sboms reads the licence texts in the archive, and holds the document beside it to them.
func TestCheckSBOMsHoldsTheConsoleToThePagesInItsArchive(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	config := write("config.yaml", []byte("builds:\n  - {id: actor-console, builder: rust, binary: console}\narchives:\n"+
		"  - {id: actor-console, name_template: \"sluis-actor-console_{{ .Version }}_{{ .Os }}_{{ .Arch }}\"}\n"))
	images := write("images.yaml", []byte("images:\n  - {name: actor-console, dockerfile: d, package: sluis-actor-console, source: archive, bin: console, licence: MIT, layers: 1, files: [/usr/f]}\n"))
	write("metadata.json", []byte(`{"version":"0.0.0","commit":"`+strings.Repeat("a", 40)+`","date":"2026-01-01T00:00:00Z"}`))
	base := filepath.Base(consoleArchive(t, dir, twoLicences))
	lacks := base + ": the SBOM lacks pkg:npm/react@19.3.1"
	d := goodSPDX(strings.TrimSuffix(base, ".tar.gz"), "pkg:cargo/")
	check := func() string {
		write(base+".sbom.spdx.json", raw(t, d))
		return strings.Join(CheckSBOMs(config, images, dir, dir), "\n")
	}
	d["packages"] = append(d["packages"].([]map[string]any), npm("@bufbuild/protobuf", "2.17.0", "Apache-2.0 AND BSD-3-Clause", "pkg:npm/%40bufbuild/protobuf@2.17.0"))
	if got := check(); !strings.Contains(got, lacks) {
		t.Errorf("a document without react: %q", got)
	}
	d["packages"] = append(d["packages"].([]map[string]any), npm("react", "19.3.1", "MIT", "pkg:npm/react@19.3.1"))
	if got := check(); strings.Contains(got, base) {
		t.Errorf("a document with both: %q", got)
	}
}
