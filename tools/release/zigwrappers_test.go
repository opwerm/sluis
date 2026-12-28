package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The wrappers of cargo-zigbuild are made by one run alone, for both targets, with a cargo that compiles nothing.
func TestTheWrappersAreMadeForEveryTargetWithoutABuild(t *testing.T) {
	dir := t.TempDir()
	stub := "#!/bin/sh\necho \"$CARGO $*\" >> \"$LOG\"\n"
	if err := os.WriteFile(filepath.Join(dir, "cargo-zigbuild"), []byte(stub), 0o700); err != nil { //nolint:gosec // a test stand-in
		t.Fatal(err)
	}
	logf := filepath.Join(dir, "log")
	cmd := exec.Command("bash", mustAbs(t, "zig-wrappers.sh")) //nolint:gosec // this repository's script
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "LOG="+logf)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("zig-wrappers.sh: %v\n%s", err, out)
	}
	b, err := os.ReadFile(logf) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	want := "true zigbuild --release --target=x86_64-unknown-linux-musl\ntrue zigbuild --release --target=aarch64-unknown-linux-musl\n"
	if string(b) != want {
		t.Errorf("cargo-zigbuild was run as\n%swant\n%s", b, want)
	}
}

// Everything that starts GoReleaser makes the wrappers first, and stops when that fails.
func TestTheWrappersAreMadeBeforeEveryGoReleaser(t *testing.T) {
	for _, header := range []string{"release-build skip=", "release-snapshot:"} {
		script := recipeScript(t, header)
		log := runRecipe(t, script, "").log
		if w, g := lineStarts(log, "zig-wrappers.sh"), lineStarts(log, "goreleaser"); w < 0 || g < w {
			t.Errorf("%s does not make the wrappers before goreleaser: %v", header, log)
		}
		if run := runRecipe(t, script, "zig-wrappers.sh"); !run.fail || lineStarts(run.log, "goreleaser") >= 0 {
			t.Errorf("%s goes on after the wrappers failed: %v", header, run.log)
		}
	}
	for _, file := range []string{"../../Justfile", "preview-rust.sh"} {
		b, err := os.ReadFile(file) //nolint:gosec // this repository's file
		if err != nil {
			t.Fatal(err)
		}
		before, found := "", false
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			if strings.Contains(l, "goreleaser release ") || strings.Contains(l, "goreleaser build ") {
				found = true
				if before != "tools/release/zig-wrappers.sh" {
					t.Errorf("%s: %q does not follow zig-wrappers.sh", file, l)
				}
			}
			before = l
		}
		if !found {
			t.Errorf("%s: no goreleaser was found", file)
		}
	}
}
