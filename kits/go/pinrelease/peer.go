package pinrelease

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"path/filepath"

	"go.yaml.in/yaml/v3"

	"sluis.id/kits/go/configpayload"
)

// ReleaseSocketName is the file name of the card driver's socket of the PIN release
// (atoom.key.pinrelease.v1alpha1). It is in the directory of the driver's key-store socket, with the same owner, group,
// mode and peer check. The card driver serves it and key@ dials it; neither takes a flag for it.
const ReleaseSocketName = "pin-release.sock"

// ReleaseSocket is the path of the PIN release socket of the driver whose key-store socket is driverSocket.
func ReleaseSocket(driverSocket string) string {
	return filepath.Join(filepath.Dir(driverSocket), ReleaseSocketName)
}

// wrappingPurpose is the purpose of the wrapping key of a node in the slot map.
const wrappingPurpose = "wrapping"

// Thumbprint is the JWK thumbprint of RFC 7638, section 3.2, of an EC key on P-256 or P-384: SHA-256 of the JSON object
// with the members crv, kty, x and y in that order and no white space, base64url without padding. The coordinates have
// the full length of the curve (RFC 7518, section 6.2.1.2).
func Thumbprint(pub *ecdsa.PublicKey) (string, error) {
	ek, err := pub.ECDH()
	if err != nil {
		return "", err
	}
	point := ek.Bytes() // 0x04 | X | Y, each coordinate the size of the curve
	n := (len(point) - 1) / 2
	crv := "P-384"
	if pub.Curve == elliptic.P256() {
		crv = "P-256"
	}
	enc := base64.RawURLEncoding
	j := `{"crv":"` + crv + `","kty":"EC","x":"` + enc.EncodeToString(point[1:1+n]) + `","y":"` + enc.EncodeToString(point[1+n:]) + `"}`
	sum := sha256.Sum256([]byte(j))
	return enc.EncodeToString(sum[:]), nil
}

// ListedPeer returns the pin-release key of a node that the KeyPlan payload lists as a board, with the label of its pair: the slot map
// names it with a P-384 pin-release key in slot 87 and a P-384 wrapping key, and the wrapping key is the P-384 half of an entry of
// node_keys whose label is in recipients. A board that was taken out of all lists is not listed. The key is nil for such a
// node, and an error is a payload that is refused. Revocations are not in the KeyPlan: the caller checks them.
//
// The rules of the recipients hold for the whole plan (CheckPairPlan), so a plan that names a board in one of the three
// lists and not in the others is refused, and no board is listed by it. A plan with no recipients lists no board.
func ListedPeer(payload []byte, node string) (pub *ecdsa.PublicKey, label string, err error) {
	slotMap, err := SlotMapOf(payload)
	if err != nil {
		return nil, "", err
	}
	recipients, err := recipientsOf(payload)
	if err != nil {
		return nil, "", err
	}
	recovery, err := keyListOf(payload, "recovery_keys")
	if err != nil {
		return nil, "", err
	}
	nodeKeys, err := keyListOf(payload, "node_keys")
	if err != nil {
		return nil, "", err
	}
	pairs, err := CheckPairPlan(recipients, recovery, nodeKeys, slotMap)
	if err != nil {
		return nil, "", err
	}
	signer, ok := SignerKey(slotMap, node)
	if node == "" || !ok {
		return nil, "", nil
	}
	pub, ok = p384Key(signer.GetPublicKey())
	if !ok {
		return nil, "", nil
	}
	for _, n := range slotMap {
		if n.GetNode() != node {
			continue
		}
		for _, k := range n.GetSlots() {
			if k.GetPurpose() != wrappingPurpose {
				continue
			}
			pair, ok := pairs.NodeOf(k.GetPublicKey())
			if !ok {
				return nil, "", nil
			}
			return pub, pair.Label, nil
		}
	}
	return nil, "", nil
}

func p384Key(spki []byte) (*ecdsa.PublicKey, bool) {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, false
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return nil, false
	}
	return pub, true
}

// keyListOf reads recovery_keys or node_keys of a payload that SlotMapOf has accepted; absent and null are no key.
func keyListOf(payload []byte, key string) ([][]byte, error) {
	item, err := planItem(payload)
	if err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(item.Content); i += 2 {
		if item.Content[i].Value == key && !configpayload.IsNull(item.Content[i+1]) {
			return DecodeKeyList(item.Content[i+1], "default."+key)
		}
	}
	return nil, nil
}

// recipientsOf reads the recipients of a payload that SlotMapOf has accepted.
func recipientsOf(payload []byte) ([]string, error) {
	item, err := planItem(payload)
	if err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(item.Content); i += 2 {
		if item.Content[i].Value != "recipients" || configpayload.IsNull(item.Content[i+1]) {
			continue
		}
		list := item.Content[i+1]
		if list.Kind != yaml.SequenceNode {
			return nil, errors.New("default.recipients: must be a list")
		}
		out := make([]string, 0, len(list.Content))
		for _, n := range list.Content {
			if !configpayload.IsString(n) {
				return nil, errors.New("default.recipients: must be a list of strings")
			}
			out = append(out, n.Value)
		}
		return out, nil
	}
	return nil, nil
}
