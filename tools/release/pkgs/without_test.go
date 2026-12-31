package pkgs

import (
	"slices"
	"strings"
	"testing"
)

// A release from before an executable existed is packaged without the package of that executable, and no other package goes.
func TestThePackagesOfAnOlderReleaseLeaveOutWhatItDidNotHave(t *testing.T) {
	all := realSpecs(t)
	got, err := WithoutArchives(all, "sluis-actor-kv")
	if err != nil {
		t.Fatal(err)
	}
	names := func(specs []Spec) (res []string) {
		for _, s := range specs {
			res = append(res, s.Name)
		}
		return res
	}
	want := slices.DeleteFunc(names(all), func(n string) bool { return n == "sluis-kv" })
	if len(want) != len(all)-1 || !slices.Equal(names(got), want) {
		t.Errorf("left %v, want %v", names(got), want)
	}
	// The adapter for Cloudflare, programs and the console are newer than the first release: their package goes, and the packages that release had stay.
	if got, err = WithoutArchives(all, "sluis-actor-adapter-cloudflare"); err != nil || len(got) != len(all)-1 {
		t.Errorf("without the adapter for Cloudflare: %d packages, %v; want %d", len(got), err, len(all)-1)
	}
	if got, err = WithoutArchives(all, "sluis-actor-programs"); err != nil || len(got) != len(all)-1 {
		t.Errorf("without programs: %d packages, %v; want %d", len(got), err, len(all)-1)
	}
	if got, err = WithoutArchives(all, "sluis-actor-console"); err != nil || len(got) != len(all)-1 {
		t.Errorf("without console: %d packages, %v; want %d", len(got), err, len(all)-1)
	}
	if got, err = WithoutArchives(all, ""); err != nil || len(got) != len(all) {
		t.Errorf("with no archive: %d packages, %v; want all %d", len(got), err, len(all))
	}
}

func TestAPackageIsLeftOutOnlyAsAWholeAndWhenNothingNamesIt(t *testing.T) {
	for name, c := range map[string]struct{ absent, want string }{
		"a package that gained an executable": {"sluis-actor-policy", "sluis holds executables the release had"},
		"a package that another one needs":    {"sluis-actor-store", "depends on sluis-store"},
		"an archive nobody builds":            {"sluis-actor-nobody", "no package holds"},
		"the same twice":                      {"sluis-actor-kv,sluis-actor-kv", "not a list"},
		"an empty entry":                      {"sluis-actor-kv,", "not a list"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := WithoutArchives(realSpecs(t), c.absent)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("WithoutArchives(%q) = %d packages, %v; want an error with %q", c.absent, len(got), err, c.want)
			}
		})
	}
}
