package mintd

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

// parentKey is a key of R2 that an operator made: the value of a MinterSecret.
type parentKey struct {
	ID     string
	Secret string
}

var (
	parentIDRE     = regexp.MustCompile(`^[0-9A-Za-z]{16,128}$`)
	parentSecretRE = regexp.MustCompile(`^[0-9A-Za-z+/=_-]{32,256}$`)
)

var errParent = errors.New("the value of the parent key does not fit")

// readParent reads the value of a MinterSecret: a JSON object with access_key_id and secret_access_key, as the page of
// Cloudflare names them. The error holds nothing of the value.
func readParent(value []byte) (parentKey, error) {
	var v struct {
		ID     string `json:"access_key_id"`
		Secret string `json:"secret_access_key"`
	}
	if json.Unmarshal(value, &v) != nil || !parentIDRE.MatchString(v.ID) || !parentSecretRE.MatchString(v.Secret) {
		return parentKey{}, errParent
	}
	return parentKey{ID: v.ID, Secret: v.Secret}, nil
}

// key is a short-lived key for one bucket.
type key struct {
	id, secret, session string
	expires             time.Time
}

// claims are what Cloudflare reads from a key that is signed locally
// (https://developers.cloudflare.com/r2/api/s3/temporary-credentials/, read 2026-12-28).
type claims struct {
	Bucket  string `json:"bucket"`
	Scope   string `json:"scope"`
	Paths   *paths `json:"paths,omitempty"`
	Subject string `json:"sub"`
	Issuer  string `json:"iss"`
	Aud     string `json:"aud"`
	Issued  int64  `json:"iat"`
	Expires int64  `json:"exp"`
}

type paths struct {
	Prefixes []string `json:"prefixPaths"`
}

// The scopes of Cloudflare for objects. The ones for the bucket itself are never signed here.
const (
	scopeRead      = "object-read-only"
	scopeReadWrite = "object-read-write"
)

// jwtHeader is the header of every key, as Cloudflare prints it.
const jwtHeader = `{"alg":"HS256","typ":"JWT"}`

// host is the S3 address of the account of a target. The jurisdiction of a bucket is a part of it.
func host(t *configv2alpha1.R2Target) string {
	if j := t.GetJurisdiction(); j != "" {
		return t.GetAccount() + "." + j + ".r2.cloudflarestorage.com"
	}
	return t.GetAccount() + ".r2.cloudflarestorage.com"
}

// sign makes the key of a target that begins at issued. The same input gives the same key: there is nothing random in it, so a
// grant that is used twice gives one key.
func sign(p parentKey, t *configv2alpha1.R2Target, issued time.Time, life time.Duration) (key, error) {
	c := claims{
		Bucket: t.GetBucket(), Subject: t.GetAccount(), Issuer: p.ID, Aud: host(t),
		Issued: issued.Unix(), Expires: issued.Add(life).Unix(),
	}
	switch t.GetAccess() {
	case "read":
		c.Scope = scopeRead
	case "read-write":
		c.Scope = scopeReadWrite
	default:
		return key{}, errors.New("the target names no access")
	}
	if ps := t.GetPrefixes(); len(ps) > 0 {
		for _, one := range ps {
			if one == "" {
				return key{}, errors.New("an empty prefix is the whole bucket")
			}
		}
		c.Paths = &paths{Prefixes: ps}
	}
	body, err := json.Marshal(c)
	if err != nil {
		return key{}, err
	}
	b64 := base64.RawURLEncoding
	msg := b64.EncodeToString([]byte(jwtHeader)) + "." + b64.EncodeToString(body)
	h := hmac.New(sha256.New, []byte(p.Secret))
	h.Write([]byte(msg))
	jwt := msg + "." + b64.EncodeToString(h.Sum(nil))
	sum := sha256.Sum256([]byte(jwt))
	return key{
		id: p.ID, secret: hex.EncodeToString(sum[:]), session: base64.StdEncoding.EncodeToString([]byte("jwt/" + jwt)),
		expires: time.Unix(c.Expires, 0).UTC(),
	}, nil
}
