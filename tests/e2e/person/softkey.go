package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
)

// softKey is a software authenticator with one ES256 credential, as the tests of `session` have it (softkey_test.go there): it
// answers the options of a registration and of a sign-in the way a browser and a security key do. The key is made for the run and
// is written nowhere.
type softKey struct {
	id     []byte
	priv   *ecdsa.PrivateKey
	handle []byte // the user handle that the registration gave
	origin string
	synced bool   // the passkey can leave its device: it reports BE and BS, and no counter
	count  uint32 // the counter of a device-bound one
}

func newSoftKey(origin string, synced bool) (*softKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return &softKey{id: id, priv: priv, origin: origin, synced: synced}, nil
}

// ceremonyOptions are the fields of the options of both ceremonies that the authenticator reads.
type ceremonyOptions struct {
	Challenge string `json:"challenge"`
	RP        struct {
		ID string `json:"id"`
	} `json:"rp"`
	RPID string `json:"rpId"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// authData is the authenticator data without the attested credential data (WebAuthn section 6.1): the hash of the relying party,
// the flags and the counter. The person is present and verified.
func (k *softKey) authData(rpID string, flags byte) []byte {
	flags |= 0x01 | 0x04
	if k.synced {
		flags |= 0x08 | 0x10
	}
	h := sha256.Sum256([]byte(rpID))
	return binary.BigEndian.AppendUint32(append(h[:], flags), k.count)
}

func (k *softKey) clientData(typ, challenge string) ([]byte, error) {
	return json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
}

// create answers the options of a registration with an attestation of the format "none".
func (k *softKey) create(options []byte) (string, error) {
	var o ceremonyOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return "", fmt.Errorf("the options of the registration: %w", err)
	}
	var err error
	if k.handle, err = base64.RawURLEncoding.DecodeString(o.User.ID); err != nil {
		return "", fmt.Errorf("the user handle of the options: %w", err)
	}
	pt, err := k.priv.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		return "", err
	}
	cd, err := k.clientData("webauthn.create", o.Challenge)
	if err != nil {
		return "", err
	}
	// The authenticator data with the attested credential data: no AAGUID, the id, and the public key as a COSE_Key (EC2, ES256,
	// P-256, x and y).
	data := append(k.authData(o.RP.ID, 0x40), make([]byte, 16)...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(k.id))) //nolint:gosec // 32 bytes
	data = append(data, k.id...)
	data = append(data, 0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01)
	data = append(append(data, 0x21, 0x58, 0x20), pt[1:33]...)
	data = append(append(data, 0x22, 0x58, 0x20), pt[33:65]...)
	// The attestation object, a CBOR map of three texts: fmt "none", an empty attStmt, and authData.
	obj := append([]byte{0xA3, 0x63}, "fmt"...)
	obj = append(append(obj, 0x64), "none"...)
	obj = append(append(append(obj, 0x67), "attStmt"...), 0xA0)
	obj = append(append(obj, 0x68), "authData"...)
	obj = append(append(obj, 0x58, byte(len(data))), data...) //nolint:gosec // 164 bytes
	return k.credential(map[string]any{"clientDataJSON": b64url(cd), "attestationObject": b64url(obj), "transports": []string{"usb"}})
}

// get answers the options of a sign-in, with the user handle.
func (k *softKey) get(options []byte) (string, error) {
	var o ceremonyOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return "", fmt.Errorf("the options of the sign-in: %w", err)
	}
	cd, err := k.clientData("webauthn.get", o.Challenge)
	if err != nil {
		return "", err
	}
	if !k.synced {
		k.count++
	}
	data := k.authData(o.RPID, 0)
	h := sha256.Sum256(cd)
	signed := sha256.Sum256(append(append([]byte{}, data...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, signed[:])
	if err != nil {
		return "", err
	}
	return k.credential(map[string]any{
		"clientDataJSON": b64url(cd), "authenticatorData": b64url(data), "signature": b64url(sig), "userHandle": b64url(k.handle),
	})
}

// credential is the PublicKeyCredential that the script of the page would post, as JSON.
func (k *softKey) credential(response map[string]any) (string, error) {
	b, err := json.Marshal(map[string]any{
		"id": b64url(k.id), "rawId": b64url(k.id), "type": "public-key", "authenticatorAttachment": "cross-platform",
		"response": response, "clientExtensionResults": map[string]any{},
	})
	return string(b), err
}
