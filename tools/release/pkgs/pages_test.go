package pkgs

import (
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func hashed(name, ext, body string) (path, content string) {
	sum := sha256.Sum256([]byte(body))
	return fmt.Sprintf("assets/%s-%x.%s", name, sum[:8], ext), body
}

func goodPages() map[string][]byte {
	js, jsBody := hashed("console", "js", "export {};")
	css, cssBody := hashed("style", "css", "p{}")
	return map[string][]byte{js: []byte(jsBody), css: []byte(cssBody), "third-party-licences.txt": []byte("a-library 1.2.3 (MIT)\n\nMIT\n"),
		"index.html": []byte(`<link rel="stylesheet" href="/` + css + `"><script type="module" src="/` + js + `"></script>`)}
}

func TestThePagesOfAReleaseAreWhatTheirBuildMakes(t *testing.T) {
	if p := PagesProblems(goodPages()); len(p) != 0 {
		t.Fatalf("good pages have problems: %q", p)
	}
	js, _ := hashed("console", "js", "export {};")
	for name, c := range map[string]struct {
		change func(map[string][]byte)
		want   string
	}{
		"nothing at all":           {func(m map[string][]byte) { clear(m) }, "does not hold pages/index.html"},
		"no licence texts":         {func(m map[string][]byte) { delete(m, "third-party-licences.txt") }, "does not hold pages/third-party-licences.txt"},
		"empty licence texts":      {func(m map[string][]byte) { m["third-party-licences.txt"] = nil }, "third-party-licences.txt"},
		"licences of nobody":       {func(m map[string][]byte) { m["third-party-licences.txt"] = []byte("MIT") }, "not with a name, a version and a licence"},
		"another content":          {func(m map[string][]byte) { m[js] = []byte("alert(1)") }, "does not have the hash of its name"},
		"a script that is missing": {func(m map[string][]byte) { delete(m, js) }, "names /assets/console-"},
		"a script nobody loads":    {func(m map[string][]byte) { p, b := hashed("more", "js", "1"); m[p] = []byte(b) }, "is not named by the page"},
		"a source map":             {func(m map[string][]byte) { m["assets/console.js.map"] = []byte("{}") }, "is not a file that the build"},
		"a way out":                {func(m map[string][]byte) { m["../../bin/sh"] = []byte("x") }, "is not a file that the build"},
		"too large": {func(m map[string][]byte) {
			m["third-party-licences.txt"] = []byte(strings.Repeat("x", pagesBytes))
		}, "the front takes"},
	} {
		m := goodPages()
		c.change(m)
		if p := PagesProblems(m); !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) {
			t.Errorf("%s: no problem with %q among %q", name, c.want, p)
		}
	}
}

// The front reads the pages at its start, so the package that brings them starts it again; it is a unit of another package.
func TestTheScriptsOfThePagesStartTheirFrontAgain(t *testing.T) {
	unit, err := os.ReadFile("../../../" + UnitsDir + "/" + pagesFront)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"ConditionPathExists=" + pagesDir + "index.html\n", "--bundle " + strings.TrimSuffix(pagesDir, "/") + " "} {
		if !strings.Contains(string(unit), line) {
			t.Errorf("the front does not read the pages where the package puts them: no %q", line)
		}
	}
	const front = "'sluis-entry-console@*.service'"
	n := 0
	for _, s := range realSpecs(t) {
		holds := HoldsPages(s)
		if holds {
			n++
			if s.Name != pagesPackage || slices.Contains(s.Units, pagesFront) {
				t.Errorf("%s holds the pages with the units %v", s.Name, s.Units)
			}
			if !strings.Contains(s.Scripts["prerm"], front) {
				t.Errorf("%s leaves the front running with pages that are gone", s.Name)
			}
		}
		if got := strings.Contains(s.Scripts["postinst"], front); got != (holds || s.Name == "sluis") {
			t.Errorf("%s: the front in its postinst is %v", s.Name, got)
		}
	}
	if n != 1 {
		t.Errorf("%d packages hold the pages", n)
	}
}
