package pkgs

import (
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The card driver is the one executable of the release that is not static: it links libpcsclite, which speaks the protocol of the
// card service of the system it runs on. So it is built natively (NativeTool), its package depends on the card service, and the
// package ships the files that choose the driver where nothing reads them.

// NativeTool is the `tool:` of the builds of .goreleaser.yaml whose executable the native build made (tools/gen/release).
const NativeTool = "./tools/release/native-go.sh"

// GlibcFloor is the newest glibc whose symbols a native executable may ask for: that of Amazon Linux 2023, the oldest supported system
// (REQ-DEPLOY-032). The package depends on it, and a test holds it to the floor of the native build.
const GlibcFloor = "2.34"

// cardLibrary is the one library beside the C library that a native executable links.
const cardLibrary = "libpcsclite.so.1"

// cardPackage is the package of the card driver, and cardDir the directory of its files that are not in use until a board links them.
const (
	cardPackage = "sluis-driver-key-yubikey-piv"
	cardDir     = "/usr/share/sluis/key-yubikey-piv/"
)

// cardFiles are those files, by their name in UnitsDir: the form of key@ that starts the card driver, and the two that keep everybody
// else from the card service. Each one is active only in a directory of /etc (docs/runtimes/bare-metal.md, "The card driver"), so the
// package can be on a board that runs the software driver and change nothing of it. The unit must not be below /usr/lib/systemd/system,
// where it would be a second sluis-key@.service, and systemd takes a link to a file there for an alias.
var cardFiles = map[string]string{
	"sluis-key@.service.card": "sluis-key@.service",
	"pcscd-socket.dropin":     "pcscd-socket.conf",
	"pcsc-polkit.rules":       "pcsc-polkit.rules",
}

// cardExtra reads the card files of dir, the output of tools/gen/units.
func cardExtra(dir string) ([]File, error) {
	var res []File
	for from, to := range cardFiles {
		body, err := os.ReadFile(filepath.Join(dir, from)) //nolint:gosec // the repository's own generated file
		if err != nil {
			return nil, err
		}
		res = append(res, File{Path: cardDir + to, Mode: 0o644, Body: string(body)})
	}
	return res, nil
}

// cardExternals are what the card driver needs of the system: the card service, its library, the driver of USB card readers, polkit,
// which every pcscd of the supported systems asks about a client, and the C library.
var cardExternals = []External{{"pcscd", "", ""}, {"libpcsclite1", "", ""}, {"libccid", "", ""}, {"polkitd", "", ""}, {"libc6", ">=", GlibcFloor}}

// rpmNames are the names in an .rpm of the dependencies that the two families call differently (docs/distribution/dependencies.md).
var rpmNames = map[string]string{
	"pcscd": "pcsc-lite", "libpcsclite1": "pcsc-lite-libs", "libccid": "pcsc-lite-ccid", "polkitd": "polkit", "libc6": "glibc",
}

// commonName is the name of a dependency as Externals writes it, from the name in a package of the format; "" for the other family's.
func commonName(f Format, name string) string {
	if f != RPM {
		return name
	}
	if _, deb := rpmNames[name]; deb {
		return ""
	}
	for deb, rpm := range rpmNames {
		if rpm == name {
			return deb
		}
	}
	return name
}

// NativeProblems says what is wrong with how a native executable is linked: it must ask for the card library (a driver built without
// it has the same commands and opens no card), for no library but that and the C library, and for no glibc symbol above GlibcFloor.
func NativeProblems(f *elf.File) []string {
	libs, err := f.ImportedLibraries()
	if err != nil {
		return []string{"has no list of the libraries it needs: " + err.Error()}
	}
	var problems []string
	if !slices.Contains(libs, cardLibrary) {
		problems = append(problems, "does not link "+cardLibrary+": it could not open a card")
	}
	for _, l := range libs {
		if l != cardLibrary && l != "libc.so.6" && !strings.HasPrefix(l, "ld-linux-") {
			problems = append(problems, "needs the shared library "+l+", which its package does not depend on")
		}
	}
	syms, err := f.ImportedSymbols()
	if err != nil {
		return append(problems, "has no list of the symbols it needs: "+err.Error())
	}
	above := map[string]bool{}
	for _, s := range syms {
		if v, ok := strings.CutPrefix(s.Version, "GLIBC_"); ok && newerThan(v, GlibcFloor) && !above[v] {
			above[v] = true
			problems = append(problems, fmt.Sprintf("asks for GLIBC_%s (%s), newer than the floor GLIBC_%s", v, s.Name, GlibcFloor))
		}
	}
	return problems
}

// newerThan compares two versions of numbers and dots; a part that is no number counts as newer, so it is a problem and not a pass.
func newerThan(v, floor string) bool {
	a, b := strings.Split(v, "."), strings.Split(floor, ".")
	for i := range a {
		x, err := strconv.Atoi(a[i])
		if err != nil {
			return true
		}
		y := 0
		if i < len(b) {
			y, _ = strconv.Atoi(b[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}
