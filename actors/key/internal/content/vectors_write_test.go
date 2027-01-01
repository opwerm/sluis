//go:build sluis_vectors

package content_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"
	"time"

	"sluis.id/kits/go/handoff"
	"sluis.id/kits/go/tokencert"
)

// TestWriteVectors makes new vector files: go test -tags sluis_vectors ./actors/key/internal/content -run WriteVectors. It is
// built only with that tag, so CI neither runs nor skips it. The keys of the root and the intermediate are random and thrown away; the
// token certificate is built and checked by the code under test.
func TestWriteVectors(t *testing.T) {
	old := readKeysetSPKI(t)
	rk, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ik, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root (TEST ONLY)"}, NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(20, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	rder, _ := x509.CreateCertificate(rand.Reader, rt, rt, &rk.PublicKey, rk)
	root, _ := x509.ParseCertificate(rder)
	// The intermediate is made from a request of the hand-off's shape: the extensions that `sluis key request` asks for (basic
	// constraints with path length 0, key usage certSign and cRLSign, the name constraints), taken from the request itself.
	ispki, _ := x509.MarshalPKIXPublicKey(&ik.PublicKey)
	info, err := handoff.CertificationRequestInfo(ispki, handoff.RequestSpec{
		Subject:     pkix.Name{CommonName: "sluis dev intermediate"},
		Constraints: handoff.Constraints{DNS: []string{"dev.example.org"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	isum := sha512.Sum384(info)
	isig, _ := ecdsa.SignASN1(rand.Reader, ik, isum[:])
	csrDER, err := handoff.AssembleCSR(info, isig)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := handoff.VerifyCSR(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	it := &x509.Certificate{SerialNumber: big.NewInt(2), RawSubject: csr.RawSubject, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 13, 0), ExtraExtensions: csr.Extensions}
	ider, err := x509.CreateCertificate(rand.Reader, it, root, &ik.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(ider)
	serial, _ := tokencert.NewSerial(nil)
	tbs, err := tokencert.TBS(tokencert.Params{Serial: serial, Issuer: inter.RawSubject, IssuerKeyID: inter.SubjectKeyId, SPKI: old, Boundary: "dev",
		NotBefore: now.Add(-time.Minute), NotAfter: inter.NotAfter})
	if err != nil {
		t.Fatal(err)
	}
	d := sha512.Sum384(tbs)
	sig, _ := ecdsa.SignASN1(rand.Reader, ik, d[:])
	tokDER := tokencert.Assemble(tbs, sig)
	v := tokenVector{
		Note:     "A chain of a test installation as the code makes it: a root, an intermediate under it, and the token certificate that the intermediate gave to the token key of the entry 'retiring key with a certificate chain' of keyset-vectors.json. The keys of the root and of the intermediate were random and are thrown away. The vector is read by actors/key/internal/content (REQ-PKI-036); regenerate with go test -tags sluis_vectors.",
		Boundary: "dev", At: now.Format(time.RFC3339), TokenSPKI: hex.EncodeToString(old), Token: hex.EncodeToString(tokDER),
		Intermediate: hex.EncodeToString(ider), Root: hex.EncodeToString(rder), RootPin: handoff.SPKIPin(root),
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(chainVectorFile, append(out, '\n'), 0o644); err != nil { //nolint:gosec // a test vector
		t.Fatal(err)
	}
	// The same chain in the key set's known answers.
	b, _ := os.ReadFile(keysetVectorFile)
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, e := range doc["published"].([]any) {
		k := e.(map[string]any)
		// An RSA entry keeps its stand-in chain: the key set must not carry it (REQ-KEYS-265).
		if k["jwk"].(map[string]any)["kty"] == "RSA" {
			continue
		}
		if _, ok := k["x5c"]; !ok {
			continue
		}
		k["x5c"] = []any{v.Token, v.Intermediate, v.Root}
		k["jwk"].(map[string]any)["x5c"] = []any{stdb64(tokDER), stdb64(ider), stdb64(rder)}
	}
	out, _ = json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(keysetVectorFile, append(out, '\n'), 0o644); err != nil { //nolint:gosec // a test vector
		t.Fatal(err)
	}
}

func stdb64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func readKeysetSPKI(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(keysetVectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var ks struct {
		Published []struct {
			X5C  []string `json:"x5c"`
			SPKI string   `json:"spki"`
		} `json:"published"`
	}
	if err := json.Unmarshal(b, &ks); err != nil {
		t.Fatal(err)
	}
	for _, k := range ks.Published {
		if len(k.X5C) > 0 {
			return unhex(t, k.SPKI)
		}
	}
	t.Fatal("no entry with a chain")
	return nil
}
