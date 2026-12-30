package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sluis.id/tools/release/pkgs"
)

// native-go.sh gives GoReleaser the executable of the native build, for the architecture and the version of the release, or fails.
func TestTheNativeToolTakesTheExecutableOfItsVersionAlone(t *testing.T) {
	script, err := filepath.Abs("../../" + strings.TrimPrefix(pkgs.NativeTool, "./"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put := func(arch, body string) {
		p := filepath.Join(dir, "dist/native", arch, "drivers/key/x")
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		// The artifact of a job has lost the mode.
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("arm64", "arm64 0.1.0-alpha.3 end")
	put("amd64", "amd64 0.0.0-dev end")
	run := func(arch, version string, args ...string) (string, error) {
		c := exec.Command("bash", append([]string{script}, args...)...) //nolint:gosec // the script of this repository
		c.Dir = dir
		c.Env = append(os.Environ(), "GOARCH="+arch, "SLUIS_VERSION="+version)
		out, err := c.CombinedOutput()
		return string(out), err
	}
	out := filepath.Join(dir, "dist/release/x_linux_arm64/x")
	if msg, err := run("arm64", "0.1.0-alpha.3", "build", "-ldflags=-s -w", "-o", out, "./drivers/key/x"); err != nil {
		t.Fatalf("%v: %s", err, msg)
	}
	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("%v, %v", info, err)
	}
	if b, err := os.ReadFile(out); err != nil || string(b) != "arm64 0.1.0-alpha.3 end" { //nolint:gosec // a test file
		t.Fatalf("%q, %v", b, err)
	}
	for name, c := range map[string]struct{ arch, version, pkg, want string }{
		"another version":          {"amd64", "0.1.0-alpha.3", "./drivers/key/x", "is not of the version 0.1.0-alpha.3"},
		"another package":          {"arm64", "0.1.0-alpha.3", "./drivers/key/y", "there is no dist/native/arm64/drivers/key/y"},
		"no version":               {"arm64", "", "./drivers/key/x", "SLUIS_VERSION is not set"},
		"a version like a pattern": {"arm64", "0.1.0.alpha.3", "./drivers/key/x", "is not of the version"},
	} {
		t.Run(name, func(t *testing.T) {
			gone := filepath.Join(t.TempDir(), "x")
			msg, err := run(c.arch, c.version, "build", "-o", gone, c.pkg)
			if err == nil || !strings.Contains(msg, c.want) {
				t.Errorf("%v: %s, want %q", err, msg, c.want)
			}
			if _, err := os.Stat(gone); err == nil {
				t.Error("it left a file for GoReleaser to pack")
			}
		})
	}
}
