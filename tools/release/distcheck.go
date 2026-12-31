package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"sluis.id/tools/release/pkgs"
)

// arches are the architectures of every release (ADR 0013: every artifact is built for amd64 and arm64).
var arches = map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}

type config struct {
	Builds []struct {
		ID     string `yaml:"id"`
		Binary string `yaml:"binary"`
		Tool   string `yaml:"tool"`
	} `yaml:"builds"`
	SBOMs []struct {
		ID string `yaml:"id"`
	} `yaml:"sboms"`
	Archives []struct {
		ID           string   `yaml:"id"`
		IDs          []string `yaml:"ids"`
		NameTemplate string   `yaml:"name_template"`
	} `yaml:"archives"`
}

// loadConfig reads the parts of .goreleaser.yaml the checks use.
func loadConfig(p string) (config, error) {
	var c config
	raw, err := os.ReadFile(p) //nolint:gosec // the repository's own configuration
	if err != nil {
		return c, err
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("%s: %w", p, err)
	}
	return c, nil
}

func yamlUnmarshal(raw []byte, v any) error { return yaml.Unmarshal(raw, v) }

var nameTemplate = regexp.MustCompile(`^([a-z0-9-]+)_\{\{ \.Version \}\}_\{\{ \.Os \}\}_\{\{ \.Arch \}\}$`)

// CheckDist reads what a GoReleaser run left in dist, against the configuration it ran with, and returns every problem.
// It proves, for each archive the configuration names and each architecture: the archive exists, SHA256SUMS and the .sha256
// beside it carry its real hash, it holds the executable and the licence and nothing else, the executable is a static ELF
// of the architecture (or one that the native build made and that is linked as it may be), and the release version is in it. An archive nobody asked for is a problem too.
func CheckDist(configPath, dist string) []string { return checkDist(configPath, dist, false, "") }

// checkDist is CheckDist; late says that sums-add has run, so SHA256SUMS may also list what the release job adds to it. Before
// that, a line for the audit catalogue, the list of images or an image SBOM is a build that sums what only the release job makes,
// and it is refused here, before anything is pushed, and not by a failing sums-add after the images are. arch lists the
// architectures of a preview build (pkgs.BuildArches); empty is every one.
func checkDist(configPath, dist string, late bool, arch string) []string {
	var problems []string
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	raw, err := os.ReadFile(configPath) //nolint:gosec // the repository's own configuration
	if err != nil {
		return []string{err.Error()}
	}
	var cfg config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return []string{fmt.Sprintf("%s: %v", configPath, err)}
	}
	if len(cfg.Archives) == 0 {
		return []string{fmt.Sprintf("%s has no archive: an empty release is a failure", configPath)}
	}
	m, err := distMeta(dist)
	if err != nil {
		return []string{err.Error()}
	}
	version := m.Version
	built, err := pkgs.BuildArches(arch, version)
	if err != nil {
		return []string{err.Error()}
	}

	// The executables must not carry the paths of the machine that built them (Go has -trimpath, Rust --remap-path-prefix).
	var forbidden []string
	if root, err := filepath.Abs(filepath.Dir(configPath)); err == nil && len(root) > 4 {
		forbidden = append(forbidden, root)
	}
	if home := os.Getenv("HOME"); len(home) > 5 {
		forbidden = append(forbidden, home)
	}

	binaryOf, native := map[string]string{}, map[string]bool{}
	for _, b := range cfg.Builds {
		binaryOf[b.ID], native[b.ID] = b.Binary, b.Tool == pkgs.NativeTool
	}

	sums, err := readSums(filepath.Join(dist, "SHA256SUMS"))
	if err != nil {
		bad("%v", err)
	}
	expected := map[string]bool{}
	for _, a := range cfg.Archives {
		m := nameTemplate.FindStringSubmatch(a.NameTemplate)
		if m == nil {
			bad("archive %s: name_template %q is not <name>_{{ .Version }}_{{ .Os }}_{{ .Arch }}", a.ID, a.NameTemplate)
			continue
		}
		bin := binaryOf[a.ID]
		if bin == "" || len(a.IDs) != 1 || a.IDs[0] != a.ID {
			bad("archive %s: it must take the one build of the same id, which must name a binary", a.ID)
			continue
		}
		for _, arch := range built {
			machine := arches[arch]
			name := fmt.Sprintf("%s_%s_linux_%s.tar.gz", m[1], version, arch)
			expected[name] = true
			path := filepath.Join(dist, name)
			body, err := os.ReadFile(path) //nolint:gosec // GoReleaser's own output
			if err != nil {
				bad("%s: the archive is missing (%s, %s)", name, a.ID, arch)
				continue
			}
			sum := sha256.Sum256(body)
			hexSum := hex.EncodeToString(sum[:])
			if got, ok := sums[name]; !ok {
				bad("%s: SHA256SUMS does not list it", name)
			} else if got != hexSum {
				bad("%s: SHA256SUMS says %s, the file is %s", name, got, hexSum)
			}
			each, err := readSums(path + ".sha256")
			switch {
			case err != nil:
				bad("%v", err)
			case len(each) != 1 || each[name] != hexSum:
				bad("%s.sha256 does not hold exactly the hash of the archive", name)
			}
			for _, p := range checkArchive(name, body, bin, machine, version, forbidden, native[a.ID]) {
				bad("%s", p)
			}
			// With an sboms stage, the SPDX document of the archive is a release file too, and SHA256SUMS covers it.
			if len(cfg.SBOMs) > 0 {
				doc := name + ".sbom.spdx.json"
				expected[doc] = true
				dbody, err := os.ReadFile(filepath.Join(dist, doc)) //nolint:gosec // GoReleaser's own output
				if err != nil {
					bad("%s: the SBOM is missing (%s, %s)", doc, a.ID, arch)
				} else {
					dsum := sha256.Sum256(dbody)
					if got, ok := sums[doc]; !ok || got != hex.EncodeToString(dsum[:]) {
						bad("%s: SHA256SUMS does not list it with its hash", doc)
					}
				}
			}
		}
	}
	// The release file of the trial is made by the release job, beside the list of images that it holds.
	if late {
		expected[TrialFile(version)] = true
	}
	for name := range sums {
		// The list of images and the SBOMs of the images are added to SHA256SUMS after the images are pushed (tools/release sums).
		added := name == "release-images.txt" || name == CatalogueFile || name == PackageSumsFile || name == EvidenceFile || (strings.HasSuffix(name, ".sbom.spdx.json") && !strings.Contains(name, ".tar.gz"))
		if !expected[name] && (!late || !added) {
			bad("SHA256SUMS lists %s, which no archive of the configuration is", name)
		}
	}
	entries, err := os.ReadDir(dist)
	if err != nil {
		bad("%v", err)
	}
	for _, e := range entries {
		n := e.Name()
		if (strings.HasSuffix(n, ".tar.gz") || strings.HasSuffix(n, ".tar.gz.sha256") || strings.HasSuffix(n, ".tar.gz.sbom.spdx.json")) && !expected[strings.TrimSuffix(n, ".sha256")] {
			bad("%s: nobody asked for this file", n)
		}
	}
	sort.Strings(problems)
	return problems
}

// readSums reads a file of `<hash>  <name>` lines.
func readSums(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // GoReleaser's own output
	if err != nil {
		return nil, err
	}
	res := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		f := strings.Fields(l)
		if len(f) != 2 || len(f[0]) != 64 {
			return nil, fmt.Errorf("%s: %q is not <sha256>  <name>", filepath.Base(path), l)
		}
		if _, dup := res[f[1]]; dup {
			return nil, fmt.Errorf("%s: %s is listed twice", filepath.Base(path), f[1])
		}
		res[f[1]] = f[0]
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("%s is empty", filepath.Base(path))
	}
	return res, nil
}

// checkArchive reads one .tar.gz: the executable bin and LICENSE, in the console's its pages too (pkgs.PagesProblems), and nothing
// else; the executable is an ELF of the machine that holds the version, static or, with native, linked as a native one may be.
func checkArchive(name string, body []byte, bin string, machine elf.Machine, version string, forbidden []string, native bool) []string {
	var problems []string
	bad := func(format string, a ...any) { problems = append(problems, name+": "+fmt.Sprintf(format, a...)) }
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return []string{name + ": " + err.Error()}
	}
	tr := tar.NewReader(zr)
	seen := map[string]bool{}
	holdsPages := strings.HasPrefix(name, pkgs.PagesArchive+"_")
	pages := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return append(problems, name+": "+err.Error())
		}
		seen[h.Name] = true
		if page, ok := pkgs.IsPage(h.Name); ok && holdsPages {
			if h.Typeflag != tar.TypeReg {
				bad("%s is not a regular file", h.Name)
				continue
			}
			if pages[page], err = io.ReadAll(tr); err != nil {
				bad("%v", err)
			}
			continue
		}
		switch h.Name {
		case "LICENSE":
		case bin:
			if h.Mode&0o111 == 0 {
				bad("%s is not executable (mode %o)", bin, h.Mode)
			}
			data, err := io.ReadAll(tr)
			if err != nil {
				bad("%v", err)
				continue
			}
			for _, p := range checkExecutable(data, machine, version, forbidden, native) {
				bad("%s: %s", bin, p)
			}
		default:
			bad("holds %s, which is neither %s nor LICENSE", h.Name, bin)
		}
	}
	if holdsPages {
		for _, p := range pkgs.PagesProblems(pages) {
			bad("%s", p)
		}
	}
	for _, want := range []string{bin, "LICENSE"} {
		if !seen[want] {
			bad("does not hold %s", want)
		}
	}
	return problems
}

// checkExecutable says what is wrong with an executable of a release: not an ELF of the machine, an interpreter or a shared
// library (it must be static, ADR 0013; a native one is held to pkgs.NativeProblems), or no release version in it (the build did not
// stamp it).
func checkExecutable(data []byte, machine elf.Machine, version string, forbidden []string, native bool) []string {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return []string{"is not an ELF file: " + err.Error()}
	}
	defer func() { _ = f.Close() }()
	var problems []string
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || f.OSABI != elf.ELFOSABI_NONE && f.OSABI != elf.ELFOSABI_LINUX {
		problems = append(problems, fmt.Sprintf("is %v %v %v, not a 64-bit little-endian Linux ELF", f.Class, f.Data, f.OSABI))
	}
	if f.Machine != machine {
		problems = append(problems, fmt.Sprintf("is for %v, want %v", f.Machine, machine))
	}
	if native {
		problems = append(problems, pkgs.NativeProblems(f)...)
	} else {
		problems = append(problems, pkgs.StaticProblems(f)...)
	}
	for _, path := range forbidden {
		if bytes.Contains(data, []byte(path)) {
			problems = append(problems, "holds the build path "+path+": the build did not remap its paths")
		}
	}
	if !bytes.Contains(data, []byte(version)) {
		problems = append(problems, "does not hold the release version "+version+": the build did not stamp it")
	}
	return problems
}

// CheckDistExact is checkDist plus: dist holds exactly the files of the release and nothing else, all of them regular files. The
// job that publishes downloads dist as an artifact of the build, which is not trusted: a directory named like an SBOM would
// reach sums-add and fail after the images are pushed, and a stray file with an SBOM's name would become an asset nobody validated.
// The expected files are SHA256SUMS, metadata.json and the audit catalogue; for each archive of the configuration and each
// architecture the archive, its .sha256 and, with an sboms stage, its SBOM; and, once late, the list of images, the digests file and
// the SBOM of each image of the list.
func CheckDistExact(configPath, imagesPath, dist string, late bool) []string {
	problems := checkDist(configPath, dist, late, "")
	cfg, err := loadConfig(configPath)
	if err != nil {
		return append(problems, err.Error())
	}
	m, err := distMeta(dist)
	if err != nil {
		return append(problems, err.Error())
	}
	want := map[string]bool{"SHA256SUMS": true, "metadata.json": true, CatalogueFile: true}
	for _, a := range cfg.Archives {
		mm := nameTemplate.FindStringSubmatch(a.NameTemplate)
		if mm == nil {
			continue
		}
		for arch := range arches {
			n := fmt.Sprintf("%s_%s_linux_%s.tar.gz", mm[1], m.Version, arch)
			want[n], want[n+".sha256"] = true, true
			if len(cfg.SBOMs) > 0 {
				want[n+".sbom.spdx.json"] = true
			}
		}
	}
	if late {
		list, err := loadImageList(imagesPath)
		if err != nil {
			return append(problems, err.Error())
		}
		want["release-images.txt"], want["digests.txt"] = true, true
		// Only a release that promotes a candidate has these two (check-sums -candidate requires them there); a rehearsal has none.
		want[PackageSumsFile], want[EvidenceFile] = true, true
		want[TrialFile(m.Version)] = true
		for _, im := range list.Images {
			want[im.Name+".sbom.spdx.json"] = true
		}
	}
	entries, err := os.ReadDir(dist)
	if err != nil {
		return append(problems, err.Error())
	}
	for _, e := range entries {
		switch {
		case !e.Type().IsRegular():
			problems = append(problems, fmt.Sprintf("%s is not a regular file: a release directory holds files alone", e.Name()))
		case !want[e.Name()]:
			problems = append(problems, fmt.Sprintf("%s is not a file of the release", e.Name()))
		}
	}
	sort.Strings(problems)
	return problems
}
