package pkgs

import (
	"slices"
	"testing"
)

// Only a preview build may have fewer architectures than a release.
func TestOnlyAPreviewBuildHasFewerArchitectures(t *testing.T) {
	const preview = "2.0.0-alpha.1.20261223153317.ga37cccb4c1cc"
	for name, c := range map[string]struct {
		list, version string
		want          []string
	}{
		"a release":                           {"", "2.0.0", []string{"amd64", "arm64"}},
		"a preview of both":                   {"", preview, []string{"amd64", "arm64"}},
		"a preview of one":                    {"arm64", preview, []string{"arm64"}},
		"a release of one":                    {"arm64", "2.0.0", nil},
		"a pre-release of one":                {"arm64", "2.0.0-alpha.1", nil},
		"the snapshot of a dry run":           {"arm64", "2.0.0-alpha.0-snapshot.a37cccb", nil},
		"an architecture nobody builds":       {"riscv64", preview, nil},
		"the same twice":                      {"arm64,arm64", preview, nil},
		"a list with an empty entry, no less": {"arm64,", preview, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := BuildArches(c.list, c.version)
			if (err != nil) != (c.want == nil) || !slices.Equal(got, c.want) {
				t.Errorf("BuildArches(%q, %q) = %v, %v; want %v", c.list, c.version, got, err, c.want)
			}
		})
	}
}
