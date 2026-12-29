//go:build sluis_test

package programsd

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

// verifies: REQ-KEYS-309, REQ-KEYS-330
//
// The ids are those that another implementation made from the text of the documentation. A change of one line of the vectors, or
// of the form here, makes every value that a program holds unreadable.
func TestTheAddressVectors(t *testing.T) {
	b, err := os.ReadFile("../../../../kits/conformance/program/address-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Prefix  string `json:"prefix_hex"`
		Vectors []struct {
			Name    string   `json:"name"`
			Scope   string   `json:"scope"`
			Address []string `json:"address"`
			ID      string   `json:"id"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Prefix != hex.EncodeToString([]byte(addressPrefix)) || !strings.HasSuffix(addressPrefix, "\x00") {
		t.Errorf("the prefix is %q", addressPrefix)
	}
	if len(doc.Vectors) < 15 {
		t.Fatalf("%d vectors", len(doc.Vectors))
	}
	seen := map[string]string{}
	for _, v := range doc.Vectors {
		if _, _, ok := splitScope(v.Scope); !ok || !addressOK(v.Address) {
			t.Errorf("%s: not an address that is taken", v.Name)
		}
		got := addressID(v.Scope, v.Address)
		if got != v.ID {
			t.Errorf("%s: %s, want %s", v.Name, got, v.ID)
		}
		if other := seen[got]; other != "" {
			t.Errorf("%s and %s have one id", v.Name, other)
		}
		seen[got] = v.Name
	}
}

// FuzzAddress: the text that is hashed says where each part ends, so two addresses that differ have two hashes; and what is
// taken has the bounds of the contract.
func FuzzAddress(f *testing.F) {
	f.Add("album\n7", "albu\nm7")
	f.Add("", "\n")
	f.Add("a\x00b", "a\nb")
	f.Add("\x00\x00\x00\x01a", "a")
	f.Fuzz(func(t *testing.T, a, b string) {
		one, two := strings.Split(a, "\n"), strings.Split(b, "\n")
		if (addressHash(one) == addressHash(two)) != (a == b) {
			t.Errorf("%q and %q", one, two)
		}
		if h := addressHash(one); len(h) != 77 || strings.Trim(h, "abcdefghijklmnopqrstuvwxyz234567") != "" {
			t.Errorf("the hash is %q", h)
		}
		ok := len(one) >= 1 && len(one) <= 16
		for _, p := range one {
			ok = ok && len(p) >= 1 && len(p) <= 1024
		}
		if addressOK(one) != ok {
			t.Errorf("%q: taken is %v", one, !ok)
		}
	})
}

// FuzzScope: what is taken as a scope is two names with one dot, and nothing else is.
func FuzzScope(f *testing.F) {
	for _, s := range []string{"photos.root", "photos", ".", "a.b.c", "-.a", "a.-", "--.a", "A.b", "a.b\n", "a.\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		program, key, ok := splitScope(s)
		if !ok {
			return
		}
		if program+"."+key != s || strings.Count(s, ".") != 1 || !utf8.ValidString(s) {
			t.Errorf("taken: %q", s)
		}
		for _, name := range []string{program, key} {
			if name == "" || name == "-" || len(name) > 32 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
				t.Errorf("taken: %q", name)
			}
		}
	})
}
