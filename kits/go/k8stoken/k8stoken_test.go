package k8stoken

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

// The doors that use this package test it with whole tokens. These are the edges of each check.

var home = Issuer{Issuer: "https://kubernetes.home.local.test", Cluster: "home", TrustDomain: "dev.local.test"}

const payload = `{"iss":"https://kubernetes.home.local.test","sub":"system:serviceaccount:photos:photos","aud":["a"],"jti":"t-1",` +
	`"kubernetes.io":{"namespace":"photos","serviceaccount":{"name":"photos","uid":"u"},"pod":{"name":"photos-0","uid":"5f3c"}}}`

func TestReadSaysWhoseTokenItIs(t *testing.T) {
	w, aud, err := Read([]byte(payload), home)
	if err != nil {
		t.Fatal(err)
	}
	if w.ID != "spiffe://dev.local.test/k8s/home/ns/photos/sa/photos" || w.Pod != "photos-0" || w.PodUID != "5f3c" || string(aud) != `["a"]` {
		t.Errorf("%+v, %s", w, aud)
	}
	again, _, err := Read([]byte(strings.Replace(payload, `"t-1"`, `"t-2"`, 1)), home)
	if err != nil || len(w.Proof) != 96 || again.Proof == w.Proof || strings.Contains(w.Proof, "t-1") {
		t.Errorf("the proofs are %s and %s, %v", w.Proof, again.Proof, err)
	}
	for name, tc := range map[string]struct {
		old, now string
		want     error
	}{
		"another issuer":       {`home.local`, `away.local`, ErrClaims},
		"no namespace":         {`"namespace":"photos",`, ``, ErrClaims},
		"another subject":      {`photos:photos"`, `photos:keeper"`, ErrClaims},
		"no pod":               {`"pod":{"name":"photos-0","uid":"5f3c"}`, `"x":1`, ErrNotBound},
		"no jti":               {`"jti":"t-1",`, ``, ErrNotBound},
		"a pod in upper case":  {`photos-0`, `Photos-0`, ErrClaims},
		"a uid with a slash":   {`5f3c`, `5f/3c`, ErrClaims},
		"a pod name too long":  {`photos-0`, strings.Repeat("p", 254), ErrClaims},
		"a payload that is no": {`{"iss"`, `{iss`, ErrClaims},
	} {
		if _, _, err := Read([]byte(strings.Replace(payload, tc.old, tc.now, 1)), home); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	// A name that the configuration caused has its cause for the log, and is a claim to the caller.
	_, _, err = Read([]byte(payload), Issuer{Issuer: home.Issuer, Cluster: "home"})
	if !errors.Is(err, ErrClaims) || NoName(err) == nil || NoName(ErrClaims) != nil || err.Error() != "claims" {
		t.Errorf("%v, %v", err, NoName(err))
	}
}

func TestTimes(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := func(d int64) *int64 { v := now.Unix() + d; return &v }
	for name, tc := range map[string]struct {
		exp, iat, nbf *int64
		want          error
		short         bool
	}{
		"good":                    {at(600), at(0), at(0), nil, true},
		"over now":                {at(0), at(-600), nil, ErrExpired, false},
		"no expiry":               {nil, at(0), nil, ErrClaims, false},
		"issued within the skew":  {at(600), at(30), nil, nil, true},
		"issued beyond the skew":  {at(600), at(31), nil, ErrClaims, false},
		"valid within the skew":   {at(600), at(0), at(30), nil, true},
		"valid beyond the skew":   {at(600), at(0), at(31), ErrClaims, false},
		"no iat":                  {at(600), nil, nil, nil, false},
		"one hour":                {at(600), at(-3000), nil, nil, true},
		"one hour and one second": {at(600), at(-3001), nil, nil, false},
	} {
		issued, expires, err := Times(tc.exp, tc.iat, tc.nbf, now)
		if !errors.Is(err, tc.want) || err == nil && ShortLived(issued, expires) != tc.short {
			t.Errorf("%s: %v, short is %v", name, err, ShortLived(issued, expires))
		}
	}
	for raw, ok := range map[string]bool{"0": true, "1800000000": true, "-1": false, "1.5": false, "1e3": false, `"1"`: false, "null": false, "": false} {
		if _, got := Seconds(json.RawMessage(raw)); got != ok {
			t.Errorf("%q: %v", raw, got)
		}
	}
}

func TestPlain(t *testing.T) {
	for value, ok := range map[string]bool{
		`{"a":1,"b":{"a":2}}`:          true,
		`{"a":1,"a":2}`:                false,
		`{"a":1,"A":2}`:                false,
		`{"k":1,"` + "\u212a" + `":2}`: false, // the Kelvin sign is a k to encoding/json
		`{"x":[{"a":1,"a":2}]}`:        false,
		`{"a":`:                        false,
		strings.Repeat("[", 15) + strings.Repeat("]", 15): true,
		strings.Repeat("[", 40) + strings.Repeat("]", 40): false,
	} {
		if Plain([]byte(value)) != ok {
			t.Errorf("%s: plain is %v", value, !ok)
		}
	}
}

func TestOnlyAudience(t *testing.T) {
	for aud, ok := range map[string]bool{
		`"a"`: true, `["a"]`: true, `"b"`: false, `["a","b"]`: false, `["a","a"]`: false, `[]`: false, `null`: false, ``: false, `[1]`: false,
	} {
		if OnlyAudience(json.RawMessage(aud), "a") != ok {
			t.Errorf("%s: accepted is %v", aud, !ok)
		}
	}
}

func TestDeclaredKeysAndTheirUse(t *testing.T) {
	declare := func(bits int, use string) jose.JSONWebKey {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		text := base64.RawURLEncoding.EncodeToString
		set, err := DeclaredKeys([]*configv2alpha1.TrustedKey{{Kid: "k", Kty: "RSA", N: text(k.N.Bytes()), E: text(big.NewInt(int64(k.E)).Bytes()), Use: use}})
		if err != nil || len(set.Key("k")) != 1 {
			t.Fatalf("%v, %v", set, err)
		}
		return set.Key("k")[0]
	}
	if !Signs(declare(2048, "sig")) || !Signs(declare(2048, "")) || Signs(declare(1024, "sig")) || Signs(jose.JSONWebKey{Use: "enc"}) {
		t.Error("the wrong keys sign")
	}
	for name, set := range map[string]string{ //nolint:gosec // G101: key sets, no credential
		"no set": `[]`, "no key": `{"keys":[]}`, "a secret key": `{"keys":[{"kty":"oct","k":"AAAA","kid":"k"}]}`,
		"too many": `{"keys":[` + strings.TrimSuffix(strings.Repeat(`{"kty":"oct","k":"AAAA"},`, 33), ",") + `]}`,
	} {
		if _, err := ParseSet([]byte(set)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestAnUnknownKeyIsSaidOnceInAWhile(t *testing.T) {
	var u UnknownKeys
	now := time.Unix(1_800_000_000, 0)
	keys := []*configv2alpha1.TrustedKey{{Kid: "known"}}
	if _, _, ok := u.Warn("i", keys, "known", now); ok {
		t.Error("a key that is declared")
	}
	if text, _, ok := u.Warn("i", keys, "new", now); !ok || text != "new" {
		t.Errorf("%q, %v", text, ok)
	}
	for range 3 {
		if _, _, ok := u.Warn("i", keys, "new", now.Add(time.Second)); ok {
			t.Error("a second line at once")
		}
	}
	if text, silent, ok := u.Warn("i", keys, strings.Repeat("k", 129), now.Add(time.Minute)); !ok || silent != 3 || len(text) > 128 {
		t.Errorf("%q, %d, %v", text, silent, ok)
	}
	if _, _, ok := u.Warn("other", keys, "new", now.Add(time.Second)); !ok {
		t.Error("another issuer is quiet too")
	}
}
