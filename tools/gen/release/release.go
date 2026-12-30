// Package main generates .goreleaser.yaml from the tree: one build and one archive per executable below actors/,
// drivers/ and cli/, for amd64 and arm64 (ADR 0013, "One version"). The list of executables is found, not written, so a new
// actor or driver joins the release when it merges and a test fails while the committed file differs.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"sort"
	"strings"
	"text/template"
)

// modulePath is the main Go module (ADR 0087: the path has no version suffix).
const modulePath = "sluis.id"

// versionVar is the Go variable the release build stamps (kits/go/version).
const versionVar = modulePath + "/kits/go/version.Version"

// Exec is one executable of the release.
type Exec struct {
	Dir  string // below the repository root: actors/store, drivers/store/rqlite, cli/sluis
	Lang string // "go" or "rust"
	Bin  string // the name of the file the build makes (the Cargo bin name, or the last element of Dir)
	Pkg  string // the Cargo package, for a Rust executable
	Tags string // the Go build tags the executable needs, and so a native build (deploy/boards/native.list)
}

// Native is true for an executable that links a C library: a cross-compile with CGO off cannot make it, and a card driver
// built that way could not open a card. The native build makes it (ADR 0013; deploy/boards/native-build.sh), and the build of the
// release takes that file: its `tool:` is nativeTool, which compiles nothing. It has an archive and a package, and no image: the
// base of the images is static, and a card is a board's.
func (e Exec) Native() bool { return e.Tags != "" }

// Kind is the kind of the executable in an artifact name: actor, driver or cli.
func (e Exec) Kind() string {
	switch {
	case strings.HasPrefix(e.Dir, "actors/"):
		return "actor"
	case strings.HasPrefix(e.Dir, "drivers/"):
		return "driver"
	default:
		return "cli"
	}
}

// Name is the name of the executable in an artifact: the kind and the registry name, as images are named (actor-store,
// driver-store-rqlite). The command-line tool is the one exception, sluis, because it is no actor or driver.
func (e Exec) Name() string {
	switch e.Kind() {
	case "actor":
		return "actor-" + path.Base(e.Dir)
	case "driver":
		return "driver-" + strings.ReplaceAll(strings.TrimPrefix(e.Dir, "drivers/"), "/", "-")
	default:
		return path.Base(e.Dir)
	}
}

// ArchiveName is the name of the archive of the executable, without the version, the OS and the architecture.
func (e Exec) ArchiveName() string {
	if e.Kind() == "cli" {
		return e.Name()
	}
	return "sluis-" + e.Name()
}

// HasImage is true for an actor and a driver. The command-line tool is a tarball only: no image is named sluis (ADR 0013).
func (e Exec) HasImage() bool { return e.Kind() != "cli" }

// Pages is true for the actor of the console, whose archive also holds the pages: they and the API that they call are of one version.
func (e Exec) Pages() bool { return e.Dir == "actors/console" }

// NativeTool is what GoReleaser runs in place of the Go tool for a native executable.
func (e Exec) NativeTool() string { return nativeTool }

// nativeTool puts the executable that the native build made where GoReleaser looks for its own build. tools/release knows a native
// executable by it (pkgs.NativeTool).
const nativeTool = "./tools/release/native-go.sh"

// InstallPath is where the executable sits in a package, a tarball of the future and an image (ADR 0013, "Packaging per
// runtime"): /usr/libexec/sluis/actors/<name>, or /usr/libexec/sluis/drivers/<owner>/<name>.
func (e Exec) InstallPath() string { return "/usr/libexec/sluis/" + e.Dir }

// valid says whether a directory is where an executable may be.
func valid(dir string) bool {
	return strings.HasPrefix(dir, "actors/") || strings.HasPrefix(dir, "cli/") || (strings.HasPrefix(dir, "drivers/") && strings.Count(dir, "/") == 2)
}

// parseGoList reads the output of
//
//	go list -f '{{if eq .Name "main"}}{{.ImportPath}}{{end}}' ./actors/... ./drivers/... ./cli/...
func parseGoList(out string) ([]Exec, error) {
	var res []Exec
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		dir, ok := strings.CutPrefix(l, modulePath+"/")
		if !ok || !valid(dir) {
			return nil, fmt.Errorf("go list: %q is not a package of the main module below actors/, drivers/ or cli/", l)
		}
		res = append(res, Exec{Dir: dir, Lang: "go", Bin: path.Base(dir)})
	}
	return res, nil
}

type cargoMeta struct {
	Packages []struct {
		Name         string `json:"name"`
		ManifestPath string `json:"manifest_path"`
		Targets      []struct {
			Name string   `json:"name"`
			Kind []string `json:"kind"`
		} `json:"targets"`
	} `json:"packages"`
}

// parseCargoMetadata reads the output of `cargo metadata --format-version 1 --no-deps`: every package below actors/,
// drivers/ or cli/ that has a binary target. root is the repository root, with no trailing slash.
func parseCargoMetadata(raw []byte, root string) ([]Exec, error) {
	var m cargoMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("cargo metadata: %w", err)
	}
	var res []Exec
	for _, p := range m.Packages {
		dir, ok := strings.CutPrefix(path.Dir(p.ManifestPath), root+"/")
		if !ok || !valid(dir) {
			continue
		}
		var bins []string
		for _, t := range p.Targets {
			for _, k := range t.Kind {
				if k == "bin" {
					bins = append(bins, t.Name)
				}
			}
		}
		switch len(bins) {
		case 0:
			continue
		case 1:
			res = append(res, Exec{Dir: dir, Lang: "rust", Bin: bins[0], Pkg: p.Name})
		default:
			return nil, fmt.Errorf("%s has %d binaries (%s): one directory is one executable", dir, len(bins), strings.Join(bins, ", "))
		}
	}
	return res, nil
}

// parseNativeList reads deploy/boards/native.list: the package and the Go build tags, separated by a tab.
func parseNativeList(raw string) (map[string]string, error) {
	res := map[string]string{}
	for _, l := range strings.Split(raw, "\n") {
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 2 || f[0] == "" || f[1] == "" {
			return nil, fmt.Errorf("native.list: %q is not <package><tab><tags>", l)
		}
		res[f[0]] = f[1]
	}
	return res, nil
}

// Combine joins the Go and Rust executables, marks the native ones and sorts them by directory. A directory that holds two
// executables, a native entry that names no executable, and an empty result are errors.
func Combine(goExecs, rustExecs []Exec, native map[string]string) ([]Exec, error) {
	seen := map[string]bool{}
	var all []Exec
	for _, e := range append(append([]Exec{}, goExecs...), rustExecs...) {
		if seen[e.Dir] {
			return nil, fmt.Errorf("%s is both a Go and a Rust executable", e.Dir)
		}
		seen[e.Dir] = true
		if tags, ok := native[e.Dir]; ok {
			if e.Lang != "go" {
				return nil, fmt.Errorf("native.list names %s, which is not a Go executable", e.Dir)
			}
			e.Tags = tags
		}
		all = append(all, e)
	}
	for dir := range native {
		if !seen[dir] {
			return nil, fmt.Errorf("native.list names %s, which is no executable of the tree", dir)
		}
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("no executable found below actors/, drivers/ or cli/: an empty release is a failure")
	}
	names := map[string]string{}
	for _, e := range all {
		if other, dup := names[e.Name()]; dup {
			return nil, fmt.Errorf("%s and %s are both named %s", other, e.Dir, e.Name())
		}
		names[e.Name()] = e.Dir
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Dir < all[j].Dir })
	return all, nil
}

// Discover finds the executables of the tree at root by asking the Go and the Cargo tools, which build.sh asks too.
func Discover(root string) ([]Exec, error) {
	run := func(name string, args ...string) ([]byte, error) {
		c := exec.Command(name, args...) //nolint:gosec // go and cargo, with arguments written in this file
		c.Dir = root
		var stderr bytes.Buffer
		c.Stderr = &stderr
		out, err := c.Output()
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}
		return out, nil
	}
	gl, err := run("go", "list", "-f", `{{if eq .Name "main"}}{{.ImportPath}}{{end}}`, "./actors/...", "./drivers/...", "./cli/...")
	if err != nil {
		return nil, err
	}
	goExecs, err := parseGoList(string(gl))
	if err != nil {
		return nil, err
	}
	meta, err := run("cargo", "metadata", "--format-version", "1", "--no-deps", "--locked")
	if err != nil {
		return nil, err
	}
	rustExecs, err := parseCargoMetadata(meta, absRoot(root))
	if err != nil {
		return nil, err
	}
	nl, err := readFile(root, "deploy/boards/native.list")
	if err != nil {
		return nil, err
	}
	native, err := parseNativeList(nl)
	if err != nil {
		return nil, err
	}
	return Combine(goExecs, rustExecs, native)
}

var rustTargets = []string{"x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"}

const header = `# Generated by tools/gen/release from the tree (go list, cargo metadata, deploy/boards/native.list).
# Do not edit: run ` + "`just release-gen`" + `.
#
# One build and one archive per executable of actors/, drivers/ and cli/, for linux on amd64 and arm64 (ADR 0013,
# "One version"): Go with CGO off and -trimpath, Rust through cargo-zigbuild, under cargo auditable and with the build paths
# remapped, to static musl, both stamped with the release version.
# An executable that links a C library (deploy/boards/native.list) cannot be cross-compiled: the native build (.github/workflows/native.yaml;
# ` + "`just build-native`" + `) has made it before this runs, for each architecture, and its ` + "`tool`" + ` only takes that file.
#
# GoReleaser only builds here: ` + "`goreleaser release --skip=publish`" + ` runs with no token, because the build runs the
# build scripts of every dependency. Publishing is a second step with the credentials (` + "`just release-publish`" + `,
# tools/release publish): the images, from deploy/release/images.yaml, and the GitHub release.
`

const preamble = `version: 2
project_name: sluis
dist: dist/release
report_sizes: true

# The release notes are the CHANGELOG, written by hand (docs/contributing/workflow.md).
changelog:
  disable: true

# A dry run: the version is the tag-like version of GORELEASER_CURRENT_TAG and the commit.
snapshot:
  version_template: "{{ .Version }}-snapshot.{{ .ShortCommit }}"
`

// File is a file of the output, by name below the repository root.
type File struct {
	Name string
	Body string
	Mode os.FileMode
}

// Generate makes every file of the release: the GoReleaser configuration, the list of images and the Dockerfile of each.
func Generate(execs []Exec) []File {
	files := []File{{Name: ".goreleaser.yaml", Body: Render(execs), Mode: 0o644}, {Name: imagesFile, Body: RenderImages(execs), Mode: 0o644}}
	for _, e := range execs {
		if e.HasImage() && !e.Native() {
			files = append(files, File{Name: dockerfileDir + "/Dockerfile." + e.Name(), Body: RenderDockerfile(e), Mode: 0o644})
		}
	}
	files = append(files, File{Name: dockerfileDir + "/Dockerfile." + vendorRqlite.ImageName(), Body: renderVendorDockerfile(vendorRqlite), Mode: 0o644})
	return files
}

// Render writes the configuration for the executables.
func Render(execs []Exec) string {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString(preamble)
	b.WriteString("\nbuilds:\n")
	for _, e := range execs {
		if err := buildTmpl.Execute(&b, e); err != nil {
			panic(err)
		}
	}
	b.WriteString("\narchives:\n")
	for _, e := range execs {
		if err := archiveTmpl.Execute(&b, e); err != nil {
			panic(err)
		}
	}
	b.WriteString(checksumFooter)
	return b.String()
}

func tmpl(name, s string) *template.Template {
	return template.Must(template.New(name).Funcs(template.FuncMap{"targets": func() []string { return rustTargets }}).Parse(s))
}

var buildTmpl = tmpl("build", `  - id: {{ .Name }}
{{- if .Native }}
    builder: go
    main: ./{{ .Dir }}
    binary: {{ .Bin }}
    tool: {{ .NativeTool }}
    goos: [linux]
    goarch: [amd64, arm64]
    env: ["SLUIS_VERSION={{"{{ .Version }}"}}"]
    mod_timestamp: "{{"{{ .CommitTimestamp }}"}}"
{{- else if eq .Lang "go" }}
    builder: go
    main: ./{{ .Dir }}
    binary: {{ .Bin }}
    goos: [linux]
    goarch: [amd64, arm64]
    env: [CGO_ENABLED=0]
    flags: [-trimpath]
    ldflags: ["-s -w -X `+versionVar+`={{"{{ .Version }}"}}"]
    mod_timestamp: "{{"{{ .CommitTimestamp }}"}}"
{{- else }}
    builder: rust
    dir: .
    binary: {{ .Bin }}
    tool: ./tools/release/cargo-auditable.sh
    command: zigbuild
    flags: [--release, --locked, --package={{ .Pkg }}]
    env:
      - "SLUIS_VERSION={{"{{ .Version }}"}}"
      - "RUSTFLAGS=--remap-path-prefix={{"{{ .Env.PWD }}"}}=/src --remap-path-prefix={{"{{ .Env.HOME }}"}}=/home"
    targets: [{{ range $i, $t := targets }}{{ if $i }}, {{ end }}{{ $t }}{{ end }}]
{{- end }}
`)

var archiveTmpl = tmpl("archive", `  - id: {{ .Name }}
    ids: [{{ .Name }}]
    formats: [tar.gz]
    name_template: "{{ .ArchiveName }}_{{"{{ .Version }}"}}_{{"{{ .Os }}"}}_{{"{{ .Arch }}"}}"
{{- if .Pages }}
    # The pages of the console, which `+"`just console-build`"+` makes before this runs (tools/release/pkgs/pages.go).
    files:
      - LICENSE
      - src: console/dist/**
        dst: pages
        info: { mode: 0644, mtime: "{{"{{ .CommitDate }}"}}" }
{{- else }}
    files: [LICENSE]
{{- end }}
`)

// checksumFooter: the checksums. SHA256SUMS lists every archive; the .sha256 beside each archive is made by the step below, which
// GoReleaser calls a signature only because that is the stage that makes one file per artifact: it signs nothing.
const checksumFooter = `
# SHA256SUMS over every archive. A .sha256 beside each archive follows (ADR 0013, "Signing and checksums").
checksum:
  name_template: SHA256SUMS
  algorithm: sha256

signs:
  - id: sha256-each
    artifacts: archive
    cmd: tools/release/sha256-each.sh
    args: ["${artifact}", "${signature}"]
    signature: "${artifact}.sha256"
    output: false

# An SPDX JSON SBOM beside each archive, made by syft from the unpacked archive. The Go modules are read from the build
# information of the executable and the Rust crates from the list that ` + "`cargo auditable`" + ` records in it (tools/release/cargo-auditable.sh).
# The npm packages in the pages of the console come from the licence texts beside the pages.
# GoReleaser runs the command in dist/, so it is found on PATH: the recipes put tools/release there. The images' SBOMs are made
# from the registry after the push (tools/release/sbom-images.sh).
sboms:
  - id: archives
    artifacts: archive
    cmd: sbom-archive.sh
    args: ["${artifact}", "${document}"]
    documents: ["${artifact}.sbom.spdx.json"]
`
