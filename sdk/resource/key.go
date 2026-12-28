package resource

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
)

// maxKeyFile is the most bytes of a key file that are read.
const maxKeyFile = 16 << 10

// ReadKey reads the key of a server in front: a file with one PKCS#8 PEM block, "PRIVATE KEY", of an ECDSA key of P-256
// or P-384. An error names the file and says nothing of what is in it.
func ReadKey(file string) (crypto.Signer, error) {
	f, err := os.Open(file) //nolint:gosec // the path is the operator's configuration
	if err != nil {
		return nil, fmt.Errorf("resource: the key file: %w", err)
	}
	defer func() { _ = f.Close() }()
	bad := fmt.Errorf("resource: %s is not one PKCS#8 PEM private key of ECDSA P-256 or P-384", file)
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil || len(b) > maxKeyFile {
		return nil, bad
	}
	b = bytes.TrimSpace(b)
	block, rest := pem.Decode(b)
	if block == nil || !bytes.HasPrefix(b, []byte("-----BEGIN ")) || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) > 0 {
		return nil, bad
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, bad
	}
	k, ok := key.(*ecdsa.PrivateKey)
	if !ok || k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
		return nil, bad
	}
	return k, nil
}
