package pkgs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// SystemdFloor is the systemd of Amazon Linux 2023 (ADR 0013, "Supported platforms"); a test holds it to credential_floor of the
// boards deploy.
const SystemdFloor = "252"

// versionRE is the shape of a release version (the same as tools/release's).
var versionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// DistVersion reads the version of the build from GoReleaser's metadata.json.
func DistVersion(dist string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dist, "metadata.json")) //nolint:gosec // GoReleaser's own output
	if err != nil {
		return "", err
	}
	var m struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", fmt.Errorf("metadata.json: %w", err)
	}
	// metadata.json comes out of the build job, which runs third-party code: the version becomes a file name and a dependency.
	if !versionRE.MatchString(m.Version) {
		return "", fmt.Errorf("metadata.json: %q is not a release version", m.Version)
	}
	return m.Version, nil
}

// Relation writes a dependency in the syntax of the format: `name (= 1.2.3)` in a .deb, `name = 1.2.3` in an .rpm. The .rpm side
// rejects the parentheses ("malformed relation"), and a .deb needs them.
func Relation(f Format, name, op, version string) string {
	switch {
	case op == "":
		return name
	case f == Deb:
		return name + " (" + op + " " + version + ")"
	default:
		return name + " " + op + " " + version
	}
}

// External is a dependency on something outside the release, by its name in Debian and Ubuntu. Where Rocky Linux and Amazon Linux call
// it something else, rpmNames has that name (the matrix of docs/distribution/dependencies.md is the list, and a test holds the floors
// to the boards deploy).
type External struct{ Name, Op, Version string }

// Rel writes the dependency in the syntax of the format, with the name of its family.
func (e External) Rel(f Format) string {
	name := e.Name
	if n := rpmNames[name]; f == RPM && n != "" {
		name = n
	}
	return Relation(f, name, e.Op, e.Version)
}

// Externals are the Depends, Recommends and Suggests of a package on the system, per format.
func Externals(s Spec) (depends, recommends, suggests []External) {
	switch s.Role {
	case RoleCLI:
		// ca-certificates for `sluis trust sync`, xdg-open for the sign-in in a browser; no systemd, so that a workstation with
		// none installs the CLI (decision 17 of 2026-11-08).
		depends = []External{{"ca-certificates", "", ""}}
		suggests = []External{{"xdg-utils", "", ""}}
	case RoleBase:
		// systemd for the units of policy and entry, and with them for everything that depends on sluis. No ca-certificates: the
		// package that holds an actor with HTTPS calls has its own (below), and nothing in sluis makes one.
		depends = []External{{"systemd", ">=", SystemdFloor}}
	}
	// ca-certificates in the package that holds an actor with HTTPS calls to the system roots (HTTPSActors), whichever package that is.
	for _, e := range s.Execs {
		if strings.HasPrefix(e.Dest, "/usr/libexec/sluis/actors/") && HTTPSActors[path.Base(e.Dest)] {
			depends = append(depends, External{"ca-certificates", "", ""})
			break
		}
	}
	if slices.ContainsFunc(s.Execs, func(e Exec) bool { return e.Native }) {
		depends = append(depends, cardExternals...)
	}
	return depends, nil, suggests
}

// ArchiveEntry is an executable and the licence read from an archive of GoReleaser.
type ArchiveEntry struct {
	Exe     []byte
	Mode    int64
	ModTime time.Time
	Licence []byte
	Pages   map[string][]byte // the pages of the console, by their name among them (pages.go); nil in every archive but one
}

// ReadArchive reads the executable bin and LICENSE of <dist>/<prefix>_<version>_linux_<arch>.tar.gz.
func ReadArchive(dist, prefix, version, arch, bin string) (ArchiveEntry, error) {
	var e ArchiveEntry
	p := filepath.Join(dist, fmt.Sprintf("%s_%s_linux_%s.tar.gz", prefix, version, arch))
	raw, err := os.ReadFile(p) //nolint:gosec // GoReleaser's own output
	if err != nil {
		return e, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return e, fmt.Errorf("%s: %w", p, err)
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return e, fmt.Errorf("%s: %w", p, err)
		}
		if name, ok := IsPage(h.Name); ok && prefix == PagesArchive && h.Typeflag == tar.TypeReg {
			body, err := io.ReadAll(tr)
			if err != nil {
				return e, err
			}
			if e.Pages == nil {
				e.Pages = map[string][]byte{}
			}
			e.Pages[name] = body
			continue
		}
		switch h.Name {
		case bin:
			if e.Exe, err = io.ReadAll(tr); err != nil {
				return e, err
			}
			e.Mode, e.ModTime = h.Mode, h.ModTime
		case "LICENSE":
			if e.Licence, err = io.ReadAll(tr); err != nil {
				return e, err
			}
		}
	}
	if e.Exe == nil || e.Licence == nil {
		return e, fmt.Errorf("%s does not hold %s and LICENSE", p, bin)
	}
	return e, nil
}
