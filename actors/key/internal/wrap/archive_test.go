//go:build sluis_test

package wrap_test

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"atoom.id/key/pair"

	"sluis.id/actors/key/internal/wrap"
)

// TestTheKeyOfABackupArchiveOpensForItsRecipientsAndIsNoDataKey opens the archive keys in an archive that the Rust library wrote, and
// in one of the second implementation, with the binding of a data key (docs/reference/backup-archive.md). Whoever makes an archive
// needs only public keys, so the archive key has the form without a maker, and key@ never opens it as a data key.
//
// verifies: REQ-BACKUP-020
func TestTheKeyOfABackupArchiveOpensForItsRecipientsAndIsNoDataKey(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "..", "kits", "conformance", "backup")
	b, err := os.ReadFile(filepath.Join(dir, "archive-vectors.json")) //nolint:gosec // a file of the repository
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Keys map[string]struct {
			Seed    unhexed `json:"mlkem1024_seed"`
			Private unhexed `json:"private"`
			Label   string  `json:"label"`
		} `json:"keys"`
		Archives []struct {
			Name   string `json:"name"`
			Base64 []byte `json:"base64"`
		} `json:"archives"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	archives := map[string][]byte{}
	for _, a := range v.Archives {
		if a.Name == "small" {
			archives[a.Name] = a.Base64
		}
	}
	if archives["written-by-rust"], err = os.ReadFile(filepath.Join(dir, "written-by-rust.archive")); err != nil { //nolint:gosec // the same
		t.Fatal(err)
	}
	if len(archives) != 2 {
		t.Fatalf("%d archives, want 2", len(archives))
	}
	for name, a := range archives {
		var header struct {
			Boundary   string `json:"boundary"`
			Recipients []struct {
				Enc       []byte `json:"enc"`
				Recipient string `json:"recipient"`
				Wrapped   []byte `json:"wrapped"`
			} `json:"recipients"`
		}
		if err := json.Unmarshal(bytes.SplitN(a, []byte("\n"), 3)[1], &header); err != nil {
			t.Fatal(err)
		}
		var keys [][]byte
		for i, role := range []string{"restore", "recovery"} {
			r, k := header.Recipients[i], v.Keys[role]
			if r.Recipient != k.Label {
				t.Fatalf("%s: recipient %d is not the %s key", name, i, role)
			}
			scalar, err := ecdh.P384().NewPrivateKey(k.Private)
			if err != nil {
				t.Fatal(err)
			}
			own, err := wrap.NewPairPrivate(k.Seed, scalar.PublicKey(), wrap.SoftwareAgree(scalar))
			if err != nil {
				t.Fatal(err)
			}
			c := wrap.Context{Boundary: header.Boundary, Tenant: "-", Purpose: "backup-archive", Generation: 1, Recipient: r.Recipient}
			key, err := own.Open(t.Context(), wrap.Info(c), r.Enc, r.Wrapped)
			if err != nil {
				t.Fatalf("%s, %s: %v", name, role, err)
			}
			keys = append(keys, key)
			for _, purpose := range []string{"backup-archive", "data"} {
				c.Purpose = purpose
				if _, err := wrap.OpenPair(t.Context(), c, own, own.Public(), r.Enc, r.Wrapped); !errors.Is(err, pair.ErrOpen) {
					t.Errorf("%s, %s: the archive key opened as a data key of the purpose %s: %v", name, role, purpose, err)
				}
			}
		}
		if !bytes.Equal(keys[0], keys[1]) {
			t.Errorf("%s: the recipients hold two keys", name)
		}
	}
}
