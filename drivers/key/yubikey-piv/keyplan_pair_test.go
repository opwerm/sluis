//go:build sluis_test

package main

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sluis.id/kits/go/pinrelease"
)

// A KeyPlan that names pairs (ADR 0101): a board is listed when the P-384 half of an entry of node_keys, whose label is in
// recipients, is its wrapping key. The rules of such a plan are held in kits/go/pinrelease, and their cases are in
// tests/testdata/signed-config/plan-pair-cases.json.

// pairOfBoard is the public pair of a board and its label: the ML-KEM-1024 half of a public test vector, then the board's
// wrapping key.
func pairOfBoard(t *testing.T, n node) (string, string) {
	t.Helper()
	raw, err := os.ReadFile("../../../tests/testdata/key/pair-wrap-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Keys []struct {
			Public string `json:"public"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Keys) == 0 {
		t.Fatalf("the vectors: %v", err)
	}
	vector, err := hex.DecodeString(f.Keys[0].Public)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&n.wrap.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := slices.Concat(vector[:pinrelease.PairSize-97], der[len(der)-97:])
	p, err := pinrelease.PairOf(public)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(public), p.Label
}

// pairPlan is a KeyPlan that names pairs: the recipients and node_keys of the listed boards, and a slot map of slots.
func pairPlan(t *testing.T, recipients, nodeKeys []node, slots ...node) []byte {
	t.Helper()
	labels, keys := []string{}, []string{}
	for _, n := range recipients {
		_, label := pairOfBoard(t, n)
		labels = append(labels, label)
	}
	for _, n := range nodeKeys {
		public, _ := pairOfBoard(t, n)
		keys = append(keys, public)
	}
	return []byte(string(planOf(t, labels, slots...)) + "  node_keys: [" + strings.Join(keys, ", ") + "]\n")
}

// verifies: REQ-KEYS-115
func TestThePlanKeysAnswerForABoardOfAPlanThatNamesPairs(t *testing.T) {
	a, b := board(t, "node-a"), board(t, "node-b")
	all := []node{a, b}
	k := reader(t, configDir(t, pairPlan(t, all, all, a, b)))
	wantKey(t, k, a)
	wantKey(t, k, b)
	wantUnlisted(t, "a node that the plan does not list", k, "node-c")

	// The switch by which key@ deletes wraps says nothing to the driver, and the plan that has it still loads.
	wantKey(t, reader(t, configDir(t, append(pairPlan(t, all, all, a, b), "  remove_unlisted_wraps: true\n"...))), a)

	// A board that leaves the slot map, recipients and node_keys is not a board any more.
	gone := reader(t, configDir(t, pairPlan(t, []node{b}, []node{b}, b)))
	wantUnlisted(t, "a board taken out", gone, a.name)
	wantKey(t, gone, b)

	// Out of one of the three places alone, the plan breaks a rule and the whole document is refused: nobody is answered.
	wantRefusedSource(t, "taken out of recipients", reader(t, configDir(t, pairPlan(t, []node{b}, all, a, b))), b)
	wantRefusedSource(t, "taken out of node_keys", reader(t, configDir(t, pairPlan(t, all, []node{b}, a, b))), b)
	wantRefusedSource(t, "taken out of both, still in the slot map", reader(t, configDir(t, pairPlan(t, []node{b}, []node{b}, a, b))), b)

	// node_keys names the board by another P-384 half than the slot map's wrapping key.
	other := node{name: a.name, key: a.key, wrap: p384(t)}
	wantRefusedSource(t, "another P-384 half", reader(t, configDir(t, pairPlan(t, []node{other, b}, []node{other, b}, a, b))), b)
}

// A node that the declaration of the source withdraws by the label of its pair gets no answer, although the declaration does not name
// its pin-release key, and it stays withdrawn when the declaration goes. The others are answered.
//
// verifies: REQ-KEYS-348
func TestAWithdrawnNodeGetsNoAnswer(t *testing.T) {
	a, b := board(t, "node-a"), board(t, "node-b")
	all := []node{a, b}
	dir := configDir(t, pairPlan(t, all, all, a, b))
	k := reader(t, dir)
	wantKey(t, k, a)
	_, label := pairOfBoard(t, a)
	put(t, dir, pinrelease.DeclarationFile, []byte("boundary: "+testBoundary+"\nkids: []\nrecipients: ["+label+"]\nreason: lost-board\n"))
	wantUnlisted(t, "a withdrawn node", k, a.name)
	wantKey(t, k, b)
	if err := os.Remove(filepath.Join(dir, pinrelease.DeclarationFile)); err != nil {
		t.Fatal(err)
	}
	wantUnlisted(t, "a declaration that was removed", k, a.name)
	wantKey(t, k, b)
}

// A plan of an earlier release lists the thumbprints of the wrapping keys. The driver refuses the whole document, alone or
// beside pairs, and says what to do.
//
// verifies: REQ-KEYS-302
func TestAPlanOfThumbprintsAnswersForNobody(t *testing.T) {
	a, b := board(t, "node-a"), board(t, "node-b")
	all := []node{a, b}
	mixed := strings.Replace(string(pairPlan(t, all, all, a, b)), "recipients: [", "recipients: ["+kid(t, a.wrap)+", ", 1)
	for name, doc := range map[string][]byte{
		"of the earlier form": planOf(t, []string{kid(t, a.wrap), kid(t, b.wrap)}, a, b),
		"a mixture":           []byte(mixed),
	} {
		k := reader(t, configDir(t, doc))
		wantRefusedSource(t, name, k, a)
		wantRefusedSource(t, name, k, b)
		if _, err := k.PeerKey(t.Context(), a.name); !strings.Contains(err.Error(), "recipients[0] is the thumbprint of a P-384 key alone") ||
			!strings.Contains(err.Error(), "list the label of a pair") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
