package registry

import (
	"maps"
	"slices"
	"testing"
)

// The verb restore writes an item at a version the caller names. store has it, for the restore command of its binary,
// on the backed-up kinds and no others, and no other actor has it on any kind.
func TestOnlyStoreRestoresAndOnlyWhatIsBackedUp(t *testing.T) {
	restored := 0
	for _, k := range Kinds() {
		for _, a := range Actors() {
			want := a.Name == "store" && k.BackedUp
			if got := StoreAllows(a.Name, k.Segment, "restore"); got != want {
				t.Errorf("%s: %s restore = %t, want %t", k.Name, a.Name, got, want)
			}
			if StoreSelfScopedFor(a.Name, k.Segment, "restore") {
				t.Errorf("%s: %s restores its own ids only, so a restore would leave the others out", k.Name, a.Name)
			}
		}
		if !k.BackedUp {
			continue
		}
		restored++
		if k.Class != "durable" {
			t.Errorf("%s: a %s kind is restored", k.Name, k.Class)
		}
	}
	if restored == 0 {
		t.Fatal("no backed-up kind: an empty sweep proves nothing")
	}
	// The serving store@ is not a caller of its own sockets.
	if MayCall("store", "store") {
		t.Error("store may call itself, so its rule for restore would be a socket's")
	}
}

// The rights of the backup job (ADR 0010), which runs in exporter@: it reads every backed-up kind as ciphertext, names the
// tenants of those that have them, and writes none of them.
func TestExporterReadsBackedUpKindsAsCiphertextOnly(t *testing.T) {
	// The kinds exporter@ reads that are not backed up, each by a rule of its own: config it follows, what it publishes, its
	// own cursor and report, and the self-scoped kinds of every actor. A new entry is a new right and is reviewed here.
	other := []string{
		"audit-log", "backup-plan", "boundary", "crl", "export-cursor", "export-destination", "export-manifest", "export-report", "key-plan", "krl",
		"lease", "log-level-override", "log-settings", "maintenance-mode", "meter", "replay-guard", "retention",
		"spent-grant", "trust-anchors", "trust-bundle", "tunables", "usage-emitter",
	}
	var seen []string
	backedUp := 0
	for _, k := range Kinds() {
		reads := StoreAllows("exporter", k.Segment, "get") || StoreAllows("exporter", k.Segment, "list") ||
			StoreAllows("exporter", k.Segment, "watch")
		if reads && k.Class == "secret" {
			t.Errorf("%s: exporter reads a secret, which store@ serves as plain bytes", k.Name)
		}
		tenants := k.BackedUp && k.Scope == "boundary+tenant"
		if got := StoreAllows("exporter", k.Segment, "list_tenants"); got != tenants {
			t.Errorf("%s: exporter list_tenants = %t, want %t", k.Name, got, tenants)
		}
		// One other actor has the verb, on one kind: key@ on DataKeyWrap, for the rewrap pass (ADR 0096).
		// verifies: REQ-KEYS-289
		for _, a := range Actors() {
			want := a.Name == "exporter" && tenants || a.Name == "key" && k.Name == "DataKeyWrap"
			if got := StoreAllows(a.Name, k.Segment, "list_tenants"); got != want {
				t.Errorf("%s: %s list_tenants = %t, want %t", k.Name, a.Name, got, want)
			}
		}
		if !k.BackedUp {
			if reads {
				seen = append(seen, k.Segment)
			}
			continue
		}
		backedUp++
		if !StoreAllows("exporter", k.Segment, "get") || !StoreAllows("exporter", k.Segment, "list") {
			t.Errorf("%s: backed up, and exporter cannot read it", k.Name)
		}
		if StoreSelfScopedFor("exporter", k.Segment, "get") || StoreSelfScopedFor("exporter", k.Segment, "list") {
			t.Errorf("%s: exporter reads its own ids only, so a backup would miss the others", k.Name)
		}
		if IsWriter("exporter", k.Segment) {
			t.Errorf("%s: exporter may write a backed-up kind", k.Name)
		}
		if k.Personal && k.Treatment == "plain" {
			t.Errorf("%s: personal data in a plain backed-up kind", k.Name)
		}
	}
	if backedUp == 0 {
		t.Fatal("no backed-up kind: an empty sweep proves nothing")
	}
	slices.Sort(seen)
	if !slices.Equal(seen, other) {
		t.Errorf("exporter reads, besides the backed-up kinds, %v; want %v", seen, other)
	}
	// The job adds no key right: it wraps the archive key and cannot unwrap it. `open` under the tenant data key is older
	// than the job (ADR 0009) and needs a sealed grant at key@, which no read gives.
	want := map[KeyUse]uint8{
		{Scope: ScopeBoundary, Purpose: "backup-archive"}: 1 << slices.Index(opNames[:], "wrap"),
		{Scope: ScopeTenant, Purpose: "data"}:             1 << slices.Index(opNames[:], "open"),
	}
	if !maps.Equal(keyRules["exporter"], want) {
		t.Errorf("exporter's key rules are %v, want %v", keyRules["exporter"], want)
	}
}
