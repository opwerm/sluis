package main

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The hardening baseline of the units, checked from outside the generator: the lines a unit must keep, and the exposure score of
// `systemd-analyze security` that it may not pass. Both are written down here and not taken from units.go, so that a line dropped
// there fails here. Lowering a number is free; raising one, or taking a line out of the baseline, loosens every host.

// baseline is every line of the sandbox that a unit has exactly once in [Service], with exactly this value.
var baseline = map[string]string{
	"NoNewPrivileges":         "yes",
	"CapabilityBoundingSet":   "",
	"AmbientCapabilities":     "",
	"ProtectSystem":           "strict",
	"ProtectHome":             "yes",
	"PrivateTmp":              "yes",
	"PrivateDevices":          "yes",
	"ProtectKernelTunables":   "yes",
	"ProtectKernelModules":    "yes",
	"ProtectKernelLogs":       "yes",
	"ProtectControlGroups":    "yes",
	"ProtectClock":            "yes",
	"ProtectHostname":         "yes",
	"ProtectProc":             "invisible",
	"ProcSubset":              "pid",
	"RestrictSUIDSGID":        "yes",
	"RestrictRealtime":        "yes",
	"RestrictNamespaces":      "yes",
	"LockPersonality":         "yes",
	"MemoryDenyWriteExecute":  "yes",
	"SystemCallArchitectures": "native",
	"SystemCallFilter":        "@system-service",
	"SystemCallErrorNumber":   "EPERM",
	"UMask":                   "0077",
	"KeyringMode":             "private",
	"RemoveIPC":               "yes",
	"SocketBindDeny":          "any",
	"MemorySwapMax":           "0",
}

// baselineExceptions are the lines that one unit has with another value, with the reason in the unit's own comment (units.go, harden).
var baselineExceptions = map[string]map[string]string{
	"sluis-writer@.service": {"ProtectClock": "no", "SystemCallFilter": "@system-service adjtimex"},
	"sluis-key@.service":    {"ProtectClock": "no", "SystemCallFilter": "@system-service adjtimex"},
	CardKeyUnitFile:         {"ProtectClock": "no", "SystemCallFilter": "@system-service adjtimex"},
}

// maxExposure is the highest exposure score of a unit, in tenths as `systemd-analyze security --threshold=` takes it (6 is 0.6):
// what a unit with no network has. The scores are those of the systemd that devbox.json pins.
const maxExposure = 6

// exposureExceptions are the units that may score higher, each with the reason. A unit that is not here has no network.
var exposureExceptions = map[string]struct {
	Max    int
	Reason string
}{
	"sluis-adapter-github@.service":           {15, "calls the API of GitHub"},
	"sluis-adapter-slack@.service":            {15, "calls the API of Slack"},
	"sluis-adapter-upstream-oidc@.service":    {15, "calls the upstream identity provider"},
	"sluis-drv-exporter-s3@.service":          {15, "calls S3 and the credential service of AWS"},
	"sluis-drv-exporter-s3-copy@.service":     {15, "calls S3 and the credential service of AWS"},
	S3ExporterUnitFile:                        {15, "is sluis-exporter@.service with the S3 blob driver"},
	"sluis-drv-store-rqlite-durable@.service": {15, "calls the board's rqlite node"},
	"sluis-drv-store-rqlite-temp@.service":    {15, "calls the board's rqlite node"},
	"sluis-exchange@.service":                 {15, "fetches the keys of the issuers of a proof"},
	"sluis-exporter@.service":                 {15, "has the egress class of its destinations"},
	"sluis-indexer@.service":                  {15, "has the egress classes of a remote blob and search engine"},
	"sluis-key@.service":                      {17, "has the egress class of a cloud key service, and reads the state of the kernel clock (adjtimex)"},
	CardKeyUnitFile:                           {17, "is sluis-key@.service with the card driver"},
	"sluis-reader@.service":                   {15, "has the egress classes of a remote blob and search engine"},
	"sluis-session@.service":                  {15, "fetches the documents of clients"},
	"sluis-store@.service":                    {15, "has the egress classes of its engines"},
	"sluis-witness@.service":                  {15, "has the egress class of a remote blob"},
	"sluis-writer@.service":                   {17, "has the egress classes of a remote blob and transport, and reads the state of the kernel clock (adjtimex)"},
}

// hostRun are the units without a network that still see the /run of the host, each with the reason. The way out through the resolver
// of the host and D-Bus is shut there path by path; everywhere else /run is empty but for /run/sluis.
var hostRun = map[string]string{
	"sluis-drv-key-yubikey-piv@.service": "reaches the card service in /run/pcscd, which can be removed and made again while the driver runs",
}

// runOf is what a unit has of /run: the lines, and no other line that could open more of it. Both ways out are Unix sockets, so
// PrivateNetwork= does not shut them. A unit with a network needs the resolver.
func runOf(name string) map[string]string {
	if _, network := exposureExceptions[name]; network {
		return map[string]string{"InaccessiblePaths": "-/run/dbus -/run/nscd"}
	}
	if _, host := hostRun[name]; host {
		return map[string]string{"InaccessiblePaths": "-/run/systemd/resolve -/run/dbus -/run/nscd"}
	}
	return map[string]string{"TemporaryFileSystem": "/run:ro", "BindReadOnlyPaths": "/run/sluis"}
}

func exposureLimit(name string) int {
	if e, ok := exposureExceptions[name]; ok {
		return e.Max
	}
	return maxExposure
}

// serviceFiles are the generated files that are a service: the templates and the variant of a template that another file name holds
// (sluis-key@.service.card).
func serviceFiles(files map[string]string) []string {
	var out []string
	for name := range files {
		if strings.Contains(name, ".service") {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// section is the text of one section of a unit file: systemd ignores a line of the sandbox that stands in another one.
func section(body, name string) string {
	var out []string
	in := ""
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, "[") {
			in = l
		} else if in == "["+name+"]" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

var memoryLimit = regexp.MustCompile(`^[1-9][0-9]*M$`)

// baselineFaults says what a service lacks of the baseline; nil when it lacks nothing. systemd adds up the values of some directives
// and takes the last of others, so it asks for exactly one line of each.
func baselineFaults(name, body string) []string {
	var faults []string
	d := directives(section(body, "Service"))
	want := func(key, value string) {
		if got := d[key]; len(got) != 1 || got[0] != value {
			faults = append(faults, fmt.Sprintf("%s: %s= is %q, want one line with %q", name, key, got, value))
		}
	}
	for _, key := range slices.Sorted(maps.Keys(baseline)) {
		value := baseline[key]
		if v, ok := baselineExceptions[name][key]; ok {
			value = v
		}
		want(key, value)
	}
	// A unit has no network at all, or it is one of the units listed above.
	if _, network := exposureExceptions[name]; network {
		want("RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6")
	} else {
		want("PrivateNetwork", "yes")
		want("RestrictAddressFamilies", "AF_UNIX")
		want("IPAddressDeny", "any")
	}
	run := runOf(name)
	for _, key := range []string{"TemporaryFileSystem", "BindReadOnlyPaths", "BindPaths", "InaccessiblePaths"} {
		if value, ok := run[key]; ok {
			want(key, value)
		} else if got := d[key]; len(got) != 0 {
			faults = append(faults, fmt.Sprintf("%s: %s= is %q, want no such line", name, key, got))
		}
	}
	if got := d["MemoryMax"]; len(got) != 1 || !memoryLimit.MatchString(got[0]) {
		faults = append(faults, fmt.Sprintf("%s: MemoryMax= is %q, want one number of MiB", name, got))
	}
	if got := d["User"]; len(got) != 1 || !strings.HasPrefix(got[0], "sluis-") {
		faults = append(faults, fmt.Sprintf("%s: User= is %q, want a user of its own", name, got))
	}
	return faults
}

// Every service keeps every line of the baseline, the card variant of key@ included, and the only other unit file, the drop-in of the
// card service's socket, opens the socket to one group and to nobody else. A file of a kind the test does not know fails it.
//
// verifies: REQ-DEPLOY-005, REQ-ISO-124
func TestEveryUnitKeepsTheBaseline(t *testing.T) {
	files := generate(t)
	services := serviceFiles(files)
	if len(services) < 31 || !slices.Contains(services, CardKeyUnitFile) {
		t.Fatalf("%d services checked, the card variant of key@ among them: %t", len(services), slices.Contains(services, CardKeyUnitFile))
	}
	for _, name := range services {
		for _, f := range baselineFaults(name, files[name]) {
			t.Error(f)
		}
	}
	for name := range exposureExceptions {
		if !slices.Contains(services, name) {
			t.Errorf("%s has an exception and is not generated", name)
		}
	}
	for name := range hostRun {
		if _, network := exposureExceptions[name]; network || !slices.Contains(services, name) {
			t.Errorf("%s has an exception for /run, and it has a network or is not generated", name)
		}
	}
	// The one socket unit is judged by TestSystemdOpensThePortOfPrograms.
	known := []string{"sluis-programs@.socket", ".service", ".service.card", ".service.s3", ".sysusers", ".tmpfiles", ".tsv", ".env", ".rules"}
	for name, body := range files {
		if name == PcscdSocketFile {
			d := directives(section(body, "Socket"))
			if len(d) != 3 || !slices.Equal(d["SocketMode"], []string{"0660"}) || !slices.Equal(d["SocketUser"], []string{"root"}) || !slices.Equal(d["SocketGroup"], []string{"sluis-pcsc-dev"}) {
				t.Errorf("%s opens the card service to more than one group: %v", name, d)
			}
			continue
		}
		if !slices.ContainsFunc(known, func(ext string) bool { return strings.HasSuffix(name, ext) }) {
			t.Errorf("%s is a kind of file that this test does not judge", name)
		}
	}
}

// The check is only worth its name if a unit that drops a line fails it: every line of the baseline, taken out of every service one at
// a time, turned off, and overridden by a second line, is a fault.
func TestTheBaselineCheckSeesADroppedLine(t *testing.T) {
	files := generate(t)
	n := 0
	for _, name := range serviceFiles(files) {
		body := files[name]
		keys := append(slices.Collect(maps.Keys(baseline)), "RestrictAddressFamilies", "MemoryMax", "User")
		if _, network := exposureExceptions[name]; !network {
			keys = append(keys, "PrivateNetwork", "IPAddressDeny")
		}
		keys = slices.AppendSeq(keys, maps.Keys(runOf(name)))
		if faults := baselineFaults(name, strings.Replace(body, "\nUMask=", "\nBindPaths=/run/dbus\nUMask=", 1)); len(faults) != 1 {
			t.Errorf("%s with the D-Bus of the host bound in has the faults %q, want one", name, faults)
		}
		for _, key := range keys {
			line := regexp.MustCompile(`(?m)^` + key + `=.*\n`)
			for what, broken := range map[string]string{
				"dropped":    line.ReplaceAllString(body, ""),
				"changed":    line.ReplaceAllString(body, key+"=no\n"),
				"overridden": line.ReplaceAllStringFunc(body, func(l string) string { return l + key + "=\n" }),
			} {
				if broken == body && what != "changed" {
					t.Errorf("%s has no %s= to break", name, key)
				}
				if broken != body && len(baselineFaults(name, broken)) == 0 {
					t.Errorf("%s with %s= %s passes the check", name, key, what)
				}
				n++
			}
		}
	}
	if n < 31*3*len(baseline) {
		t.Fatalf("only %d broken units checked", n)
	}
}

var limitRow = regexp.MustCompile("(?m)^\\| `(sluis-[^`]+)` \\| ([0-9]+) \\| [^|]+ \\|$")

// The table of the page and the table of the generator (memory.go) are the same: the page says where each number comes from. Every
// template has a row, and no row is for a unit that is not generated.
func TestThePageShowsTheMemoryLimits(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "runtimes", "bare-metal.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, text, ok := strings.Cut(string(page), "\n### The memory limits\n")
	if !ok {
		t.Fatal("docs/runtimes/bare-metal.md has no section \"The memory limits\"")
	}
	text, _, _ = strings.Cut(text, "\n## ")
	shown := map[string]int{}
	for _, m := range limitRow.FindAllStringSubmatch(text, -1) {
		if _, twice := shown[m[1]]; twice {
			t.Errorf("the page has two rows for %s", m[1])
		}
		shown[m[1]], _ = strconv.Atoi(m[2])
	}
	files := generate(t)
	for name, limit := range memoryMax {
		if shown[name] != limit {
			t.Errorf("%s has a limit of %d MiB and the page shows %d", name, limit, shown[name])
		}
		if _, ok := files[name]; !ok {
			t.Errorf("memoryMax has a row for %s, which is not generated", name)
		}
	}
	for name := range shown {
		if _, ok := memoryMax[name]; !ok {
			t.Errorf("the page has a row for %s, which has no limit", name)
		}
	}
}

var exposureLine = regexp.MustCompile(`Overall exposure level for \S+: ([0-9]+)\.([0-9]) `)

// exposure asks `systemd-analyze security --offline=yes` for the score of a service, in tenths, and whether it passes the threshold.
// It is the systemd of devbox.json. The tool runs as the manager of a user, in directories of the test: a system manager wants to make
// /run/systemd, which a CI container without systemd and without root does not let it, and would read the drop-ins of this host. The
// score is the same, because the units say KeyringMode=, the one default that differs between the two.
func exposure(t *testing.T, tool, name, body string, threshold int) (score int, passes bool) {
	t.Helper()
	dir := t.TempDir()
	unit := filepath.Join(dir, strings.TrimSuffix(strings.TrimSuffix(name, ".card"), ".s3"))
	if err := os.WriteFile(unit, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), tool, "--user", "--no-pager", "security", "--offline=yes", "--threshold="+strconv.Itoa(threshold), unit) //nolint:gosec // the pinned tool over a generated unit
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C", "HOME=" + dir, "XDG_RUNTIME_DIR=" + t.TempDir(), "SYSTEMD_UNIT_PATH=" + dir}
	out, err := cmd.CombinedOutput()
	m := exposureLine.FindSubmatch(out)
	if m == nil {
		t.Fatalf("%s: systemd-analyze printed no score (%v):\n%s", name, err, out)
	}
	whole, _ := strconv.Atoi(string(m[1]))
	tenth, _ := strconv.Atoi(string(m[2]))
	score, passes = whole*10+tenth, err == nil
	if passes != (score <= threshold) {
		t.Fatalf("%s: the score is %d against %d and systemd-analyze ended with %v", name, score, threshold, err)
	}
	return score, passes
}

// systemdAnalyze is the tool, or the end of the test: a skip on a machine that has none, and a failure where the check must run
// (SLUIS_REQUIRE_SYSTEMD_ANALYZE=1, set by `just units-check` and `just check-code-go`, which CI runs).
func systemdAnalyze(t *testing.T) string {
	t.Helper()
	tool, err := exec.LookPath("systemd-analyze")
	if err != nil {
		if os.Getenv("SLUIS_REQUIRE_SYSTEMD_ANALYZE") == "1" {
			t.Fatalf("SLUIS_REQUIRE_SYSTEMD_ANALYZE=1 and there is no systemd-analyze (it is in devbox.json, for Linux): %v", err)
		}
		t.Skip("SKIP: systemd-analyze is not installed, so no exposure score was checked")
	}
	return tool
}

// No unit scores above its limit in `systemd-analyze security`, the card variant of key@ included.
//
// verifies: REQ-DEPLOY-005
func TestNoUnitIsMoreExposedThanItsLimit(t *testing.T) {
	tool := systemdAnalyze(t)
	files := generate(t)
	services := serviceFiles(files)
	if len(services) < 31 {
		t.Fatalf("only %d services checked", len(services))
	}
	for _, name := range services {
		limit := exposureLimit(name)
		score, passes := exposure(t, tool, name, files[name], limit)
		t.Logf("%-42s %d.%d (limit %d.%d)", name, score/10, score%10, limit/10, limit%10)
		if !passes {
			t.Errorf("%s: the exposure score is %d.%d, over its limit of %d.%d", name, score/10, score%10, limit/10, limit%10)
		}
	}
}

// The score sees a weaker unit: a unit that gets a network, or loses its system call filter, passes its limit no more.
func TestTheExposureCheckSeesAWeakerUnit(t *testing.T) {
	tool := systemdAnalyze(t)
	files := generate(t)
	for name, line := range map[string]string{
		"sluis-entry@.service":               "PrivateNetwork=yes\n",
		"sluis-drv-key-yubikey-piv@.service": "SystemCallFilter=@system-service\n",
		CardKeyUnitFile:                      "SystemCallFilter=@system-service adjtimex\n",
		"sluis-writer@.service":              "CapabilityBoundingSet=\n",
	} {
		weaker := strings.Replace(files[name], line, "", 1)
		if weaker == files[name] {
			t.Fatalf("%s has no line %q", name, line)
		}
		if score, passes := exposure(t, tool, name, weaker, exposureLimit(name)); passes {
			t.Errorf("%s without %q scores %d.%d and passes its limit", name, strings.TrimSpace(line), score/10, score%10)
		}
	}
}
