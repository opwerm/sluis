//go:build sluis_test

package wrap_test

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"sluis.id/v2/actors/key/internal/wrap"
)

// TestTheKeyOfABackupArchiveIsWrappedAsADataKeyIs opens the archive keys in an archive that the Rust library wrote, and in one of the
// second implementation, with the code that key@ opens a data key with: key@ can wrap for an archive, and open one, with no change to
// the format of the archive (docs/reference/backup-archive.md, "The wrap for a P-384 key").
//
// verifies: REQ-BACKUP-020
func TestTheKeyOfABackupArchiveIsWrappedAsADataKeyIs(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "..", "kits", "conformance", "backup")
	b, err := os.ReadFile(filepath.Join(dir, "archive-vectors.json")) //nolint:gosec // a file of the repository
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Keys map[string]struct {
			Private    string `json:"private"`
			Thumbprint string `json:"thumbprint"`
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
			r := header.Recipients[i]
			if r.Recipient != v.Keys[role].Thumbprint {
				t.Fatalf("%s: recipient %d is not the %s key", name, i, role)
			}
			scalar, err := hex.DecodeString(v.Keys[role].Private)
			if err != nil {
				t.Fatal(err)
			}
			priv, err := ecdh.P384().NewPrivateKey(scalar)
			if err != nil {
				t.Fatal(err)
			}
			eph, err := wrap.ParsePublic(r.Enc)
			if err != nil {
				t.Fatal(err)
			}
			secret, err := priv.ECDH(eph)
			if err != nil {
				t.Fatal(err)
			}
			c := wrap.Context{Boundary: header.Boundary, Tenant: "-", Purpose: "backup-archive", Generation: 1, Recipient: r.Recipient}
			key, err := wrap.Unwrap(c, secret, r.Wrapped)
			if err != nil {
				t.Fatalf("%s, %s: %v", name, role, err)
			}
			keys = append(keys, key)
			c.Purpose = "data"
			if _, err := wrap.Unwrap(c, secret, r.Wrapped); err == nil {
				t.Errorf("%s, %s: the archive key opened as a data key", name, role)
			}
		}
		if !bytes.Equal(keys[0], keys[1]) {
			t.Errorf("%s: the recipients hold two keys", name)
		}
	}
}
