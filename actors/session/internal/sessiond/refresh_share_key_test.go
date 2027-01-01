//go:build sluis_test

package sessiond

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

// Two refreshes share a signing only when nothing that their tokens say, or that their lifetimes follow from, differs.
//
// verifies: REQ-SESS-078
func TestSigningKeyTellsRefreshesApart(t *testing.T) {
	base := func() (*tokenCtx, mintInput) {
		tc := &tokenCtx{
			boundary: &configv2alpha1.Boundary{Issuer: "https://issuer.test"}, client: &configv2alpha1.InstallationClient{Id: "app"},
			tenant: "acme", now: time.Unix(1000, 0), life: Lifetimes{IDToken: time.Minute, AccessToken: time.Minute},
		}
		return tc, mintInput{
			person: "p", sid: "s", scope: "openid", refresh: "s.next", groups: []string{"g"}, held: []string{"dev:api:user"},
			chainEnd: time.Unix(5000, 0), assure: assurance{amr: []string{"pwd"}, amrPresent: true},
			resource: &declaredResource{
				client:   &configv2alpha1.InstallationClient{Id: "api"},
				resource: &configv2alpha1.ClientResource{Uri: "https://api.test/"},
			},
		}
	}
	key := func(change func(*tokenCtx, *mintInput)) [32]byte {
		tc, in := base()
		change(tc, &in)
		k, err := signingKey(tc, false, in)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	same := key(func(*tokenCtx, *mintInput) {})
	// iat, and with it exp and jti, is each signing's own.
	if key(func(tc *tokenCtx, _ *mintInput) { tc.now = time.Unix(1001, 0) }) != same {
		t.Error("the time of the request is part of the key")
	}
	if key(func(tc *tokenCtx, _ *mintInput) { tc.method, tc.authenticated = "client_secret_post", true }) != same {
		t.Error("how the client proved itself is part of the key")
	}
	acr := "urn:example:acr:mfa"
	for name, change := range map[string]func(*tokenCtx, *mintInput){
		"tenant":                 func(tc *tokenCtx, _ *mintInput) { tc.tenant = "other" },
		"issuer":                 func(tc *tokenCtx, _ *mintInput) { tc.boundary.Issuer = "https://other.test" },
		"client":                 func(tc *tokenCtx, _ *mintInput) { tc.client.Id = "other" },
		"signing algorithm":      func(tc *tokenCtx, _ *mintInput) { tc.client.SigningAlg = "RS256" },
		"client cap":             func(tc *tokenCtx, _ *mintInput) { tc.client.TtlCap = durationpb.New(time.Second) },
		"lifetime":               func(tc *tokenCtx, _ *mintInput) { tc.life.AccessToken = time.Second },
		"person":                 func(_ *tokenCtx, in *mintInput) { in.person = "q" },
		"session":                func(_ *tokenCtx, in *mintInput) { in.sid = "t" },
		"refresh token":          func(_ *tokenCtx, in *mintInput) { in.refresh = "s.other" },
		"scope":                  func(_ *tokenCtx, in *mintInput) { in.scope = "openid profile" },
		"groups":                 func(_ *tokenCtx, in *mintInput) { in.groups = []string{"h"} },
		"held":                   func(_ *tokenCtx, in *mintInput) { in.held = []string{"dev:api:user", "dev:db:user"} },
		"acr":                    func(_ *tokenCtx, in *mintInput) { in.assure.acr = &acr },
		"amr":                    func(_ *tokenCtx, in *mintInput) { in.assure.amr = []string{"otp"} },
		"auth time":              func(_ *tokenCtx, in *mintInput) { in.assure.authTime, in.assure.hasAuthTime = time.Unix(900, 0), true },
		"end of the session":     func(_ *tokenCtx, in *mintInput) { in.chainEnd = time.Unix(6000, 0) },
		"resource":               func(_ *tokenCtx, in *mintInput) { in.resource.resource.Uri = "https://other.test/" },
		"resource client":        func(_ *tokenCtx, in *mintInput) { in.resource.client.Id = "other" },
		"resource client cap":    func(_ *tokenCtx, in *mintInput) { in.resource.client.TtlCap = durationpb.New(time.Second) },
		"resource cap":           func(_ *tokenCtx, in *mintInput) { in.resource.resource.TtlCap = durationpb.New(time.Second) },
		"resource client groups": func(_ *tokenCtx, in *mintInput) { in.resource.client.Requires = []string{"dev:api:user"} },
		"no resource":            func(_ *tokenCtx, in *mintInput) { in.resource = nil },
	} {
		if key(change) == same {
			t.Errorf("%s: the same key", name)
		}
	}
	tc, in := base()
	if agent, err := signingKey(tc, true, in); err != nil || agent == same {
		t.Errorf("an agent and a person share a key (%v)", err)
	}
}
