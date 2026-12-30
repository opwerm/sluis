package pkgs

import (
	"bytes"
	"debug/elf"
	"os"
	"slices"
	"strings"
	"testing"

	"sluis.id/tools/release/pkgs/elftest"
)

func cardSpec(t *testing.T) Spec {
	t.Helper()
	for _, s := range realSpecs(t) {
		if s.Name == cardPackage {
			return s
		}
	}
	t.Fatalf("the plan has no package %s", cardPackage)
	return Spec{}
}

// The package of the card driver on a board that runs the software driver: everything it holds that systemd or polkit reads is the
// driver's own template unit, which nothing starts, and the form of key@ and the locks of the card service are in no directory they read.
//
// verifies: REQ-DEPLOY-064
func TestTheCardPackageChangesNothingUntilABoardChoosesIt(t *testing.T) {
	s := cardSpec(t)
	if s.Role != RoleDriver || s.Owner != "sluis-key" || !slices.Equal(s.Needs, []string{"sluis-key"}) || len(s.Execs) != 1 || !s.Execs[0].Native {
		t.Errorf("the plan of the card package is %+v", s)
	}
	paths := map[string]string{}
	for _, f := range s.Extra {
		paths[f.Path] = f.Body
	}
	want := []string{
		"/usr/lib/systemd/system/sluis-drv-key-yubikey-piv@.service",
		"/usr/lib/sysusers.d/sluis-driver-key-yubikey-piv.conf",
		"/usr/share/sluis/key-yubikey-piv/pcsc-polkit.rules",
		"/usr/share/sluis/key-yubikey-piv/pcscd-socket.conf",
		"/usr/share/sluis/key-yubikey-piv/sluis-key@.service",
	}
	var got []string
	for p := range paths {
		got = append(got, p)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the card package holds %q, want %q", got, want)
	}
	// The scripts name the driver's own unit and not key@, pcscd or polkit: nothing of the board is stopped or started again.
	for name, body := range s.Scripts {
		for _, other := range []string{"sluis-key@", "pcscd", "polkit", cardDir} {
			if strings.Contains(body, other) {
				t.Errorf("the script %s names %s:\n%s", name, other, body)
			}
		}
	}
	// The form of key@ that the board links runs what its owner's package holds, and joins no group that neither package makes.
	key := paths[cardDir+"sluis-key@.service"]
	if !strings.Contains(key, "Requires=sluis-drv-key-yubikey-piv@%i.service") || !strings.Contains(key, "ExecStart=/usr/libexec/sluis/actors/key ") {
		t.Errorf("the card form of key@ does not start key@ after the card driver:\n%s", key)
	}
	declared := map[string]bool{}
	for _, o := range realSpecs(t) {
		if o.Name != "sluis-key" && o.Name != cardPackage {
			continue
		}
		for _, f := range o.Extra {
			if strings.HasPrefix(f.Path, sysusersDir) {
				_, groups := sysusersDecls(f.Body)
				for g := range groups {
					declared[g] = true
				}
			}
		}
	}
	joined := unitGroups(key)
	if len(joined) == 0 {
		t.Error("the card form of key@ joins no group: it could not reach the driver")
	}
	for _, g := range joined {
		if !declared[g] {
			t.Errorf("the card form of key@ joins %s, which neither sluis-key nor %s makes (status 216/GROUP)", g, cardPackage)
		}
	}
}

// Every other package is without the card's files and dependencies, so a board without the card package is as it was.
func TestOnlyTheCardPackageDependsOnTheCardService(t *testing.T) {
	n := 0
	for _, s := range realSpecs(t) {
		dep, _, _ := Externals(s)
		card := slices.ContainsFunc(dep, func(e External) bool { return rpmNames[e.Name] != "" })
		if card != (s.Name == cardPackage) {
			t.Errorf("%s depends on %v", s.Name, dep)
		}
		if card {
			n++
		}
		for _, p := range installPrefixes(s.Name) {
			if (p == cardDir) != (p == cardDir && card) {
				t.Errorf("%s may install into %s", s.Name, p)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d packages depend on the card service, want one", n)
	}
	var deb, rpm []string
	dep, _, _ := Externals(cardSpec(t))
	for _, e := range dep {
		deb, rpm = append(deb, e.Rel(Deb)), append(rpm, e.Rel(RPM))
	}
	if d := strings.Join(deb, ", "); d != "pcscd, libpcsclite1, libccid, polkitd, libc6 (>= 2.34)" {
		t.Errorf("the .deb depends on %s", d)
	}
	if r := strings.Join(rpm, ", "); r != "pcsc-lite, pcsc-lite-libs, pcsc-lite-ccid, polkit, glibc >= 2.34" {
		t.Errorf("the .rpm depends on %s", r)
	}
	// The name of the other family is no name: such a package could not be installed.
	for _, c := range []struct {
		f          Format
		name, want string
	}{{RPM, "pcsc-lite", "pcscd"}, {RPM, "pcscd", ""}, {RPM, "systemd", "systemd"}, {Deb, "pcscd", "pcscd"}, {Deb, "pcsc-lite", "pcsc-lite"}} {
		if got := commonName(c.f, c.name); got != c.want {
			t.Errorf("commonName(%s, %s) = %q, want %q", c.f, c.name, got, c.want)
		}
	}
	if _, ok := allowedExternal["pcsc-lite"]; ok {
		t.Error("the list allows an .rpm's name in a .deb")
	}
}

// verifies: REQ-DEPLOY-032
func TestANativeExecutableIsHeldToItsLibrariesAndTheGlibcFloor(t *testing.T) {
	m := elf.EM_AARCH64
	for name, c := range map[string]struct {
		exe  []byte
		want string
	}{
		"the card driver":                {elftest.Card(m, testVersion), ""},
		"an older glibc":                 {elftest.Dynamic(m, testVersion, []string{"libpcsclite.so.1", "libc.so.6", "ld-linux-aarch64.so.1"}, "GLIBC_2.2.5"), ""},
		"a newer glibc":                  {elftest.Dynamic(m, testVersion, elftest.CardLibraries, "GLIBC_2.38"), "asks for GLIBC_2.38"},
		"a glibc newer in its last part": {elftest.Dynamic(m, testVersion, elftest.CardLibraries, "GLIBC_2.34.1"), "asks for GLIBC_2.34.1"},
		"a private glibc symbol":         {elftest.Dynamic(m, testVersion, elftest.CardLibraries, "GLIBC_PRIVATE"), "asks for GLIBC_PRIVATE"},
		"a driver without the library":   {elftest.Dynamic(m, testVersion, []string{"libc.so.6"}, "GLIBC_2.34"), "could not open a card"},
		"another library":                {elftest.Dynamic(m, testVersion, append([]string{"libcrypto.so.3"}, elftest.CardLibraries...), "GLIBC_2.34"), "libcrypto.so.3"},
		"another machine":                {elftest.Card(elf.EM_X86_64, testVersion), "is for EM_X86_64"},
		"another version":                {elftest.Card(m, "0.0.0-dev"), "did not stamp it"},
	} {
		t.Run(name, func(t *testing.T) {
			got := checkELF(c.exe, m, testVersion, true)
			if c.want == "" && len(got) != 0 {
				t.Fatalf("refused: %q", got)
			}
			if c.want != "" {
				mustFind(t, got, c.want)
			}
		})
	}
	// Nothing but a native executable may be linked so.
	mustFind(t, checkELF(elftest.Card(m, testVersion), m, testVersion, false), "it is not static")
	if f, err := elf.NewFile(bytes.NewReader(elftest.Card(m, testVersion))); err != nil || len(StaticProblems(f)) != 2 {
		t.Errorf("the test executable is not a dynamic one: %v", err)
	}
	raw, err := os.ReadFile("../../gen/units/boards_scripts_test.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "glibcFloor = [2]int{"+strings.ReplaceAll(GlibcFloor, ".", ", ")+"}") {
		t.Errorf("the floor of the native build is not %s, the one of the packages", GlibcFloor)
	}
}

func TestTheListOfNativeExecutablesIsReadStrictly(t *testing.T) {
	images := "images:\n  - {name: a, package: sluis-a, source: archive, bin: a, files: [/usr/libexec/sluis/actors/a]}\nnative:\n  - {name: n, package: sluis-n, source: %, bin: n, files: [/usr/libexec/sluis/drivers/key/n]}\n"
	for source, ok := range map[string]bool{"native": true, "archive": false, "vendor": false} {
		p := t.TempDir() + "/images.yaml"
		if err := os.WriteFile(p, []byte(strings.Replace(images, "%", source, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadImages(p)
		if (err == nil) != ok || (ok && len(got) != 2) {
			t.Errorf("source %s: %v, %v", source, got, err)
		}
	}
}
