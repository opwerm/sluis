//go:build sluis_test

package sessiond

import (
	"strings"
	"testing"
)

// A user code is 8 letters of the 20 consonants of RFC 8628 section 6.1. Every letter is as likely as any other: of the 256
// values of a random byte the same number gives each, and the rest give none. A large sample holds no repeat: of 20^8 codes,
// 2000 that are drawn evenly hold one with a chance of 1 in 12,800.
//
// verifies: REQ-AUTHN-047
func TestAUserCodeIsEightLettersOfTheAlphabetEachAsLikelyAsAnyOther(t *testing.T) {
	const consonants = "BCDFGHJKLMNPQRSTVWXZ"
	count, none := map[byte]int{}, 0
	for r := range 256 {
		c, ok := userCodeLetter(byte(r))
		if !ok {
			none++
			continue
		}
		count[c]++
	}
	if len(count) != len(consonants) || none != 256%len(consonants) {
		t.Errorf("%d letters, %d bytes give none", len(count), none)
	}
	for _, c := range []byte(consonants) {
		if count[c] != 256/len(consonants) {
			t.Errorf("%c comes from %d bytes, want %d", c, count[c], 256/len(consonants))
		}
	}

	seen := map[string]bool{}
	for range 2000 {
		code, err := newUserCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(code) != 8 || strings.Trim(code, consonants) != "" {
			t.Fatalf("user code %q", code)
		}
		if seen[code] {
			t.Fatalf("%q was made twice", code)
		}
		seen[code] = true
		if back, ok := normalUserCode(shownUserCode(code)); !ok || back != code {
			t.Fatalf("%q is shown as %q, which is read as %q", code, shownUserCode(code), back)
		}
	}
}

// What a person types is read without regard to case, hyphens and spaces, and nothing else is guessed at.
func TestAUserCodeIsReadAsAPersonTypesIt(t *testing.T) {
	for typed, want := range map[string]string{
		"WDJB-MJHT":              "WDJBMJHT",
		"wdjb-mjht":              "WDJBMJHT",
		"WdJbMjHt":               "WDJBMJHT",
		"  wdjb mjht ":           "WDJBMJHT",
		"w-d-j-b-m-j-h-t":        "WDJBMJHT",
		"":                       "",
		"-":                      "",
		"WDJB-MJH":               "", // too short
		"WDJB-MJHTT":             "", // too long
		"WDJB-MJHA":              "", // a vowel
		"WDJB-MJH0":              "", // a digit
		"WDJB_MJHT":              "",
		"WDJB\tMJHT":             "",
		"WDJB–MJHT":              "", // a dash that is no hyphen
		"ŴDJB-MJHT":              "",
		strings.Repeat("B", 999): "",
	} {
		got, ok := normalUserCode(typed)
		if ok != (want != "") || (ok && got != want) {
			t.Errorf("%q is read as %q, %v; want %q", typed, got, ok, want)
		}
	}
}

// A device code is the id of an item and a secret, and no other text reaches the store as an id.
func FuzzDeviceCode(f *testing.F) {
	id, secret := strings.Repeat("a", 52), strings.Repeat("S", 43)
	for _, s := range []string{id + "." + secret, "", ".", id, id + ".", "." + secret, id + "." + secret + ".x", strings.Repeat("/", 52) + "." + secret, strings.Repeat("é", 26) + "." + secret} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, code string) {
		id, secret, ok := splitDeviceCode(code)
		if !ok {
			if id != "" || secret != "" {
				t.Fatalf("%q was refused and gave %q and %q", code, id, secret)
			}
			return
		}
		if id+"."+secret != code || len(id) != 52 || len(secret) != 43 || strings.ContainsAny(id, "/.\x00 ") {
			t.Fatalf("%q was read as %q and %q", code, id, secret)
		}
	})
}
