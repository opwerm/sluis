package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sluis.id/kits/go/pinrelease"
)

// olderKey is the SubjectPublicKeyInfo of a new P-384 key, as recovery_keys holds it in the older form.
func olderKey(t *testing.T) string {
	t.Helper()
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(der)
}

// testPair is a new public pair, as key@'s check prints it, with its label and the SubjectPublicKeyInfo of its P-384 half.
func testPair(t *testing.T) (text, label, spki string) {
	t.Helper()
	b, err := newPublicPair()
	if err != nil {
		t.Fatal(err)
	}
	p, err := pinrelease.PairOf(b)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b), p.Label, base64.RawURLEncoding.EncodeToString(p.SPKI())
}

type keyPlanDoc struct {
	Default struct {
		Recipients   []string          `json:"recipients"`
		NodeKeys     []string          `json:"node_keys"`
		RecoveryKeys []string          `json:"recovery_keys"`
		SlotMap      []json.RawMessage `json:"slot_map"`
		Remove       *bool             `json:"remove_unlisted_wraps"`
	} `json:"default"`
}

type backupPlanDoc struct {
	Default struct {
		Recipients []struct {
			Role      string `json:"role"`
			PublicKey string `json:"public_key"`
		} `json:"recipients"`
	} `json:"default"`
}

func readDoc(t *testing.T, path string, into any) {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(err)
	}
}

func TestRunWritesBothPlansOfPairs(t *testing.T) {
	node, nodeLabel, spki := testPair(t)
	recovery, recoveryLabel, _ := testPair(t)
	restore, _, _ := testPair(t)
	o := options(t.TempDir())
	o.NodeKeys, o.RecoveryKeys = []string{node}, []string{recovery}
	o.BackupKeys = []string{"restore " + restore, "recovery " + recovery}
	o.SlotMap = []string{`{"node":"board-a","slots":[{"slot":"9d","purpose":"wrapping","public_key":"` + spki + `"}]}`}
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	var plan keyPlanDoc
	readDoc(t, filepath.Join(o.Out, "key-plan.jws"), &plan)
	d := plan.Default
	// The labels are computed here: the recovery pair's, then the node's.
	if len(d.Recipients) != 2 || d.Recipients[0] != recoveryLabel || d.Recipients[1] != nodeLabel ||
		len(d.NodeKeys) != 1 || d.NodeKeys[0] != node || len(d.RecoveryKeys) != 1 || d.RecoveryKeys[0] != recovery || len(d.SlotMap) != 1 {
		t.Fatalf("the KeyPlan of pairs: %d recipients %v, %d node keys, %d recovery keys, %d slot map entries",
			len(d.Recipients), d.Recipients, len(d.NodeKeys), len(d.RecoveryKeys), len(d.SlotMap))
	}
	var backup backupPlanDoc
	readDoc(t, filepath.Join(o.Out, "backup-plan.jws"), &backup)
	want := map[string]string{"restore": restore, "recovery": recovery}
	for _, r := range backup.Default.Recipients {
		b, err := base64.StdEncoding.DecodeString(r.PublicKey)
		if err != nil || base64.RawURLEncoding.EncodeToString(b) != want[r.Role] {
			t.Fatalf("the BackupPlan's %s recipient is not the pair that was given: %v", r.Role, err)
		}
		delete(want, r.Role)
	}
	if len(want) != 0 {
		t.Fatalf("the BackupPlan lacks %d roles", len(want))
	}
}

// The switch that lets key@ delete wraps stands in the KeyPlan only when the run asks for it, in both forms, and a run that
// lists nobody cannot ask for it.
func TestTheRemovalOfUnlistedWrapsIsAskedFor(t *testing.T) {
	node, _, _ := testPair(t)
	restore, _, _ := testPair(t)
	recovery, _, _ := testPair(t)
	pairs := func(o *Options) {
		o.NodeKeys, o.BackupKeys = []string{node}, []string{"restore " + restore, "recovery " + recovery}
	}
	older := func(o *Options) { o.Recipients = []string{idA} }
	for name, list := range map[string]func(*Options){"pairs": pairs, "P-384 keys": older} {
		for _, ask := range []bool{false, true} {
			o := options(t.TempDir())
			list(&o)
			o.RemoveUnlistedWraps = ask
			if _, err := Run(o); err != nil {
				t.Fatalf("%s, asked %t: %v", name, ask, err)
			}
			var plan keyPlanDoc
			readDoc(t, filepath.Join(o.Out, "key-plan.jws"), &plan)
			if got := plan.Default.Remove; (got != nil) != ask || (ask && !*got) {
				t.Errorf("%s, asked %t: the KeyPlan has the switch %v", name, ask, got)
			}
		}
	}
	o := options(t.TempDir())
	o.RemoveUnlistedWraps = true
	if _, err := Run(o); err == nil || !strings.Contains(err.Error(), "lists recipients") {
		t.Fatalf("a plan that lists nobody: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(o.Out, "*")); len(left) != 0 {
		t.Fatalf("%d documents were written by a refused run", len(left))
	}
	if _, err := fillJSON([]byte(`{"default":{"recipients":[],"remove_unlisted_wraps":false}}`), "key-plan",
		Options{Recipients: []string{idA}, RemoveUnlistedWraps: true}, keyInput{form: formP384}, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "sets \"remove_unlisted_wraps\" itself") {
		t.Fatalf("a source that has the switch: %v", err)
	}
}

// A first start names no key: the KeyPlan stays as it is, and a BackupPlan of pairs is written.
func TestAFirstStartOfPairsHasAnEmptyKeyPlanAndABackupPlanOfPairs(t *testing.T) {
	restore, _, _ := testPair(t)
	recovery, _, _ := testPair(t)
	o := options(t.TempDir())
	o.BackupKeys = []string{"restore " + restore, "recovery " + recovery}
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	var plan keyPlanDoc
	readDoc(t, filepath.Join(o.Out, "key-plan.jws"), &plan)
	if len(plan.Default.Recipients)+len(plan.Default.NodeKeys)+len(plan.Default.RecoveryKeys) != 0 {
		t.Fatalf("the KeyPlan of a first start names keys: %+v", plan.Default)
	}
}

func TestRunRefusesEachMixedOrBrokenInputAndWritesNothing(t *testing.T) {
	node, nodeLabel, spki := testPair(t)
	other, _, _ := testPair(t)
	recovery, _, recoverySPKI := testPair(t)
	restore, _, _ := testPair(t)
	backup := []string{"restore " + restore, "recovery " + recovery}
	short := base64.RawURLEncoding.EncodeToString(make([]byte, pinrelease.PairSize-1))
	garbage := base64.RawURLEncoding.EncodeToString(make([]byte, pinrelease.PairSize))
	slot := func(node, key string) string {
		return `{"node":"` + node + `","slots":[{"slot":"9d","purpose":"wrapping","public_key":"` + key + `"}]}`
	}
	for _, c := range []struct {
		name string
		edit func(*Options)
		want string
	}{
		{"a pair beside a thumbprint", func(o *Options) { o.Recipients = []string{idA} }, "one plan has one form"},
		{"a pair beside a P-384 recovery key", func(o *Options) { o.RecoveryKeys = []string{olderKey(t)} }, "one plan has one form"},
		{"a pair recovery key beside a thumbprint", func(o *Options) { o.NodeKeys, o.RecoveryKeys, o.Recipients = nil, []string{recovery}, []string{idA} }, "one plan has one form"},
		{"a label among the thumbprints", func(o *Options) { o.NodeKeys, o.BackupKeys, o.Recipients = nil, nil, []string{nodeLabel} }, "not an RFC 7638 thumbprint"},
		{"a label beside its pair", func(o *Options) { o.NodeKeys = []string{nodeLabel + " " + node} }, "not one public pair"},
		{"a label in place of a pair", func(o *Options) { o.NodeKeys = []string{nodeLabel} }, "a public pair has 1665"},
		{"a node pair twice", func(o *Options) { o.NodeKeys = []string{node, node} }, "node key 1 is a pair that is listed twice"},
		{"a node pair that is a recovery pair", func(o *Options) { o.RecoveryKeys = []string{node} }, "node key 0 is a pair that is listed twice"},
		{"a recovery key that is not base64url", func(o *Options) { o.RecoveryKeys = []string{recovery + "="} }, "recovery key 0 is not base64url"},
		{"a short node pair", func(o *Options) { o.NodeKeys = []string{short} }, "has 1664 octets"},
		{"octets that are no pair", func(o *Options) { o.NodeKeys = []string{garbage} }, "not the public pair"},
		{"a short recovery pair", func(o *Options) { o.RecoveryKeys = []string{short} }, "has 1664 octets"},
		{"no backup keys beside node pairs", func(o *Options) { o.BackupKeys = nil }, "change together"},
		{"one backup key of two", func(o *Options) { o.BackupKeys = backup[:1] }, "one plan has one form"},
		{"backup pairs beside thumbprints", func(o *Options) { o.NodeKeys, o.Recipients = nil, []string{idA} }, "change together"},
		{"a backup pair twice", func(o *Options) { o.BackupKeys = []string{"restore " + restore, "recovery " + restore} }, "listed twice"},
		{"a role twice", func(o *Options) { o.BackupKeys = []string{"restore " + restore, "restore " + recovery} }, "names the role restore twice"},
		{"an unknown role", func(o *Options) { o.BackupKeys = []string{"audit " + restore} }, "is not `restore"},
		{"a short backup pair", func(o *Options) { o.BackupKeys = []string{"restore " + short, "recovery " + recovery} }, "has 1664 octets"},
		{"a slot map entry of no listed pair", func(o *Options) {
			o.SlotMap = []string{slot("board-a", spki), slot("board-gone", recoverySPKI)}
		}, `node "board-gone"`},
		{"a recovery half in the slot map", func(o *Options) {
			o.RecoveryKeys, o.SlotMap = []string{recovery}, []string{slot("board-a", recoverySPKI)}
		}, "recovery_keys[0]"},
	} {
		dir := t.TempDir()
		o := options(dir)
		o.NodeKeys, o.BackupKeys = []string{node, other}, backup
		c.edit(&o)
		_, err := Run(o)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a refusal that says %q", c.name, err, c.want)
		}
		if left, _ := filepath.Glob(filepath.Join(o.Out, "*")); len(left) != 0 {
			t.Errorf("%s: %d documents were written by a refused run", c.name, len(left))
		}
	}
}

// A source of another shape than the committed ones is refused, never filled beside what it holds.
func TestASourceThatPairsCannotFillIsRefused(t *testing.T) {
	node, _, _ := testPair(t)
	b, err := base64.RawURLEncoding.DecodeString(node)
	if err != nil {
		t.Fatal(err)
	}
	in := keyInput{form: formPairs, nodes: [][]byte{b}, labels: []string{"label"}}
	backup := map[string][]byte{"restore": b}
	for name, c := range map[string]struct {
		segment, source string
		in              keyInput
		keys            map[string][]byte
		want            string
	}{
		"a list of node keys already":  {"key-plan", `{"default":{"recipients":[],"node_keys":["AAAA"]}}`, in, nil, `list "node_keys" is not empty`},
		"recipients already":           {"key-plan", `{"default":{"recipients":["x"]}}`, in, nil, "recipients"},
		"a slot map of another shape":  {"key-plan", `{"default":{"recipients":[],"slot_map":"x"}}`, in, nil, "the slot map is not the one of a KeyPlan"},
		"backup recipients no list":    {"backup-plan", `{"default":{"recipients":"x"}}`, in, backup, "are no list"},
		"a backup recipient no object": {"backup-plan", `{"default":{"recipients":["x"]}}`, in, backup, "is not an object"},
		"a public key that is not base64": {"backup-plan", `{"default":{"recipients":[{"role":"restore","public_key":"*"}]}}`,
			in, backup, "is not base64"},
	} {
		_, err := fillJSON([]byte(c.source), c.segment, Options{}, c.in, c.keys, map[string]bool{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a refusal that says %q", name, err, c.want)
		}
	}
}

// A BackupPlan of pairs does not go out beside a KeyPlan of P-384 keys, and a source that is half of each is refused.
func TestTheFormOfTheBackupPlanSourceIsJudged(t *testing.T) {
	pair, _, _ := testPair(t)
	older := olderKey(t)
	plan := func(keys ...string) []byte {
		var list []string
		for i, k := range keys {
			b, err := base64.RawURLEncoding.DecodeString(k)
			if err != nil {
				t.Fatal(err)
			}
			list = append(list, `{"role":"`+backupRoles[i]+`","public_key":"`+base64.StdEncoding.EncodeToString(b)+`"}`)
		}
		return []byte(`{"default":{"recipients":[` + strings.Join(list, ",") + `]}}`)
	}
	other, _, _ := testPair(t)
	for name, c := range map[string]struct {
		source []byte
		in     form
		want   string
	}{
		"pairs beside a KeyPlan of P-384": {plan(pair, other), formP384, "change together"},
		"half of each":                    {plan(pair, older), formNone, "one plan has one form"},
		"a key of another length":         {plan("AQID", older), formNone, "neither a P-384 key nor a pair"},
	} {
		_, err := fillJSON(c.source, "backup-plan", Options{}, keyInput{form: c.in}, nil, map[string]bool{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A source of pairs already, with backup keys given, stays as it is: a run's own plan is not replaced.
	source := plan(pair, other)
	given, _, _ := testPair(t)
	third, _, _ := testPair(t)
	keys, err := backupKeys([]string{"restore " + given, "recovery " + third})
	if err != nil {
		t.Fatal(err)
	}
	got, err := fillJSON(source, "backup-plan", Options{}, keyInput{form: formPairs}, keys, map[string]bool{})
	if err != nil || string(got) != string(source) {
		t.Fatalf("a BackupPlan of pairs changed: %v", err)
	}
	// A role the plan does not have is not passed over.
	if _, err := fillJSON(plan(pair), "backup-plan", Options{}, keyInput{form: formPairs}, keys, map[string]bool{}); err == nil {
		t.Error("a backup key for a role the plan lacks was accepted")
	}
}

func TestBackupKeysNeedABackupPlanAndRefuseAP384KeyPlan(t *testing.T) {
	restore, _, _ := testPair(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "tunables.json"), []byte(`{"default":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(Options{ConfigDir: src, Out: filepath.Join(dir, "out"), BackupKeys: []string{"restore " + restore}}); err == nil ||
		!strings.Contains(err.Error(), "no backup-plan.json") {
		t.Fatalf("backup keys without a BackupPlan: %v", err)
	}
	o := options(t.TempDir())
	o.Recipients, o.BackupKeys = []string{idA}, []string{"restore " + restore}
	if _, err := Run(o); err == nil || !strings.Contains(err.Error(), "the backup keys are pairs") {
		t.Fatalf("backup keys beside thumbprints: %v", err)
	}
}

func TestNewBackupKeysAreTwoPairsAndNeverWrittenOver(t *testing.T) {
	p := filepath.Join(t.TempDir(), "backup-keys")
	if err := NewBackupKeys(p); err != nil {
		t.Fatal(err)
	}
	lines, err := readLines(p)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := backupKeys(lines)
	if err != nil || len(keys) != 2 {
		t.Fatalf("%d backup keys: %v", len(keys), err)
	}
	if err := NewBackupKeys(p); err == nil {
		t.Fatal("a file of backup keys was written over")
	}
}
