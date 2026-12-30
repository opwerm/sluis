package pkgs

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// The pages of the console (console/) travel in the archive of its actor, below pagesPrefix, and its package puts them where the front
// of the console's host reads them (tools/gen/units: `--bundle`, and the condition of the unit). The build of the release makes them once
// for both architectures, from the locked packages (`just console-build`), before GoReleaser packs the archives.

const (
	// PagesArchive is the archive that holds the pages, and no other does.
	PagesArchive = "sluis-actor-console"
	// pagesPackage is the package that installs them.
	pagesPackage = "sluis-console"
	// pagesPrefix is where they are in it.
	pagesPrefix = "pages/"
	// pagesDir is where they are installed.
	pagesDir = "/usr/share/sluis/console/"
	// pagesFront is the unit that serves them. It is in the package of its program, `sluis`, and reads them once, at its start.
	pagesFront = "sluis-entry-console@.service"
	// LicencesOfPages has the licence texts of the packages that are linked into the pages.
	LicencesOfPages = "third-party-licences.txt"
)

// What `entry` takes at the most (actors/entry/src/bundle.rs): more stops the start of the front.
const (
	pagesFiles = 256
	pagesBytes = 8 << 20
)

// pageName is every file that the build of the pages makes.
var pageName = regexp.MustCompile(`^(index\.html|third-party-licences\.txt|assets/[a-z][a-z-]*-([0-9a-f]{16})\.(js|css|svg))$`)

// IsPage says whether an entry of the archive is a file of the pages, and gives its name among them.
func IsPage(entry string) (string, bool) { return strings.CutPrefix(entry, pagesPrefix) }

// PagesProblems says why the files of an archive are not the pages of a release: a file that the build does not make, a name whose hash is
// not the content's, no page or no licence texts, or more than the front takes.
func PagesProblems(pages map[string][]byte) []string {
	var problems []string
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	total := 0
	for name, body := range pages {
		total += len(body)
		m := pageName.FindStringSubmatch(name)
		sum := sha256.Sum256(body)
		switch {
		case m == nil:
			bad("%s%s is not a file that the build of the pages makes", pagesPrefix, name)
		case len(body) == 0:
			bad("%s%s is empty", pagesPrefix, name)
		case m[2] != "" && m[2] != hex.EncodeToString(sum[:8]):
			bad("%s%s does not have the hash of its name, and a browser keeps it for ever", pagesPrefix, name)
		}
	}
	page := string(pages["index.html"])
	for _, want := range []string{"index.html", LicencesOfPages} {
		if len(pages[want]) == 0 {
			bad("does not hold %s%s", pagesPrefix, want)
		}
	}
	if len(pages[LicencesOfPages]) > 0 {
		if _, err := LinkedPackages(string(pages[LicencesOfPages])); err != nil {
			bad("%v", err)
		}
	}
	for _, name := range pageNames(pages) {
		if strings.HasPrefix(name, "assets/") && !strings.Contains(page, `"/`+name+`"`) {
			bad("%s%s is not named by the page", pagesPrefix, name)
		}
	}
	for _, m := range regexp.MustCompile(`"/(assets/[^"]*)"`).FindAllStringSubmatch(page, -1) {
		if _, ok := pages[m[1]]; !ok {
			bad("the page names /%s, which is not there", m[1])
		}
	}
	if len(pages) > pagesFiles || total > pagesBytes {
		bad("the pages are %d files and %d bytes, and the front takes %d and %d", len(pages), total, pagesFiles, pagesBytes)
	}
	sort.Strings(problems)
	return problems
}

// Linked is an npm package that is linked into the script of the pages.
type Linked struct{ Name, Version, Licence string }

// Purl is the package URL of it. The @ of a scope and a + are written as the specification of package URLs has them.
func (l Linked) Purl() string {
	return "pkg:npm/" + strings.Replace(l.Name, "@", "%40", 1) + "@" + strings.ReplaceAll(l.Version, "+", "%2B")
}

// linkedHead is the line above each licence text, which the build of the pages writes (console/scripts/build.mjs).
var linkedHead = regexp.MustCompile(`^((?:@[a-z0-9._-]+/)?[a-z0-9._-]+) ([0-9][0-9A-Za-z.+-]*) \(([^\t]+)\)$`)

// LinkedPackages reads the packages out of the licence texts of the pages. The build puts a line of 80 equals signs between two of them.
func LinkedPackages(licences string) ([]Linked, error) {
	var res []Linked
	for _, part := range strings.Split(licences, "\n"+strings.Repeat("=", 80)+"\n") {
		head, _, _ := strings.Cut(strings.TrimLeft(part, "\n"), "\n")
		m := linkedHead.FindStringSubmatch(head)
		if m == nil {
			return nil, fmt.Errorf("%s%s has a text that begins with %q and not with a name, a version and a licence", pagesPrefix, LicencesOfPages, head)
		}
		licence := m[3]
		if strings.HasPrefix(licence, "(") && strings.HasSuffix(licence, ")") {
			licence = licence[1 : len(licence)-1]
		}
		res = append(res, Linked{m[1], m[2], licence})
	}
	return res, nil
}

// PageFiles are the pages of an archive as files of the package, in the order of their names.
func PageFiles(pages map[string][]byte) []File {
	var res []File
	for _, name := range pageNames(pages) {
		res = append(res, File{Path: pagesDir + name, Mode: 0o644, Body: string(pages[name])})
	}
	return res
}

func pageNames(pages map[string][]byte) []string {
	names := make([]string, 0, len(pages))
	for name := range pages {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// HoldsPages says whether the package installs the pages: the one with the actor of the console.
func HoldsPages(s Spec) bool {
	return slices.ContainsFunc(s.Execs, func(e Exec) bool { return e.Archive == PagesArchive })
}

// pagesDirs are the directories of the pages, which the package declares.
func pagesDirs() []string {
	top := path.Clean(pagesDir)
	return []string{top, top + "/assets"}
}

// checkPages holds the pages of a package to those of its archive, which have to be the pages of a release.
func checkPages(pk *Pkg, s Spec, arch string, in CheckInput) []string {
	if !HoldsPages(s) {
		return nil
	}
	e, err := ReadArchive(in.Dist, PagesArchive, in.Version, arch, path.Base(s.Execs[0].Dest))
	if err != nil {
		return []string{err.Error()}
	}
	problems := PagesProblems(e.Pages)
	want := map[string]string{}
	for _, f := range PageFiles(e.Pages) {
		sum := sha256.Sum256([]byte(f.Body))
		want[f.Path] = hex.EncodeToString(sum[:])
	}
	for _, f := range pk.Files {
		if f.Kind != 'f' || !strings.HasPrefix(f.Path, pagesDir) {
			continue
		}
		switch sum, ok := want[f.Path]; {
		case !ok:
			problems = append(problems, fmt.Sprintf("holds %s, which the archive %s does not have", f.Path, PagesArchive))
		case sum != f.SHA256:
			problems = append(problems, fmt.Sprintf("%s is not the file of the archive %s: the hashes differ", f.Path, PagesArchive))
		case f.Mode != 0o644:
			problems = append(problems, fmt.Sprintf("%s has the mode %04o, want 0644", f.Path, f.Mode))
		}
		delete(want, f.Path)
	}
	for p := range want {
		problems = append(problems, "does not hold "+p)
	}
	return problems
}
