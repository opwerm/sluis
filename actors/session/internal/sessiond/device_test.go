//go:build sluis_test

package sessiond_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"atoom.id/common/refusal"
	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

const (
	deviceGrant     = "urn:ietf:params:oauth:grant-type:device_code"
	deviceAddress   = "198.51.100.7"
	deviceUserAgent = "example-cli/1.2 (linux; arm64)"
	// otherDevice is a second public client with the grant.
	otherDevice = "other-device"
)

// deviceEnv is an installation whose public client, a second one and a confidential one have the device authorization grant.
// The client "no-device" has it not.
func deviceEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, func(o *options) {
		o.client.DeviceAuthorization = true
		other, conf := clientOf(otherDevice), clientOf(confClient)
		other.DeviceAuthorization, conf.DeviceAuthorization, conf.Kind = true, true, "confidential"
		o.extra = []*configv2alpha1.InstallationClient{other, conf, clientOf("no-device"), {Id: "exch-app", Kind: "exchange"}}
	})
	e.store.put("installation-client-secret", "", confClient, &configv2alpha1.InstallationClientSecret{Client: confClient, Secret: []byte(confSecret)})
	return e
}

func deviceRequest(client string) *sessionv2alpha1.DeviceAuthorizationRequest {
	return &sessionv2alpha1.DeviceAuthorizationRequest{ClientId: client, Scope: "openid", Address: deviceAddress, UserAgent: deviceUserAgent}
}

func (e *env) device(r *sessionv2alpha1.DeviceAuthorizationRequest) *typev2alpha1.HttpReply {
	e.t.Helper()
	res, err := e.client.DeviceAuthorization(context.Background(), connect.NewRequest(r))
	if err != nil {
		e.t.Fatalf("DeviceAuthorization: %v", err)
	}
	return res.Msg
}

// deviceCodes asks for the two codes of a client.
func (e *env) deviceCodes(client string) (deviceCode, userCode string) {
	e.t.Helper()
	r := e.device(deviceRequest(client))
	if r.GetStatus() != http.StatusOK {
		e.t.Fatalf("device authorization: %d %s", r.GetStatus(), r.GetBody())
	}
	b := body(e.t, r)
	return b["device_code"].(string), b["user_code"].(string)
}

func pollOf(client, deviceCode string) *sessionv2alpha1.TokenRequest {
	return &sessionv2alpha1.TokenRequest{GrantType: deviceGrant, ClientId: client, DeviceCode: deviceCode}
}

func (e *env) poll(deviceCode string) *typev2alpha1.HttpReply {
	e.t.Helper()
	return e.token(pollOf(testClient, deviceCode))
}

// deviceItem is the one stored device authorization.
func (e *env) deviceItem() (id string, dc *sessionv2alpha1.DeviceCode, version uint64) {
	e.t.Helper()
	ids := e.store.ids("device-code", "")
	if len(ids) != 1 {
		e.t.Fatalf("%d device authorizations are stored", len(ids))
	}
	raw, version, _ := e.store.raw("device-code", "", ids[0])
	return ids[0], protoOf(e.t, raw, &sessionv2alpha1.DeviceCode{}), version
}

// approval signs a person in at the browser and returns what that sign-in holds: it is read from the authorization code, so
// that an approval by it is given the facts that a sign-in in the browser gives a client.
func (e *env) approval() sessiond.DeviceApproval {
	e.t.Helper()
	code, _ := e.signIn()
	id := sha384hex(code)
	raw, _, ok := e.store.raw("auth-code", testTenant, id)
	if !ok {
		e.t.Fatal("no authorization code is stored")
	}
	ac := protoOf(e.t, raw, &sessionv2alpha1.AuthCode{})
	pt, err := e.key.openForTest("cookie", &typev2alpha1.Address{Kind: "auth-code", Id: id}, ac.GetSealedFacts())
	if err != nil {
		e.t.Fatal(err)
	}
	return sessiond.DeviceApproval{
		Subject: ac.GetSubject(), Accounts: protoOf(e.t, pt, &sessionv2alpha1.SignInFacts{}).GetAccounts(),
		AuthenticatedAt: ac.GetAuthenticatedAt().AsTime(), ACR: ac.Acr, AMR: ac.GetAmr(), AuthTime: ac.GetAuthTime().AsTime(),
	}
}

// approve signs a person in and approves the device of the user code.
func (e *env) approve(userCode string) sessiond.DeviceApproval {
	e.t.Helper()
	a := e.approval()
	if err := e.svc.ApproveDevice(context.Background(), userCode, a); err != nil {
		e.t.Fatalf("approve: %v", err)
	}
	return a
}

// The answer holds the members of RFC 8628 section 3.2 and no verification_uri_complete, which is what a remote phisher would
// send. The item is found from the user code by a keyed hash, holds neither code, and lives for 10 minutes.
func TestADeviceAuthorizationIsAnsweredWithTheTwoCodes(t *testing.T) {
	e := deviceEnv(t)
	r := e.device(deviceRequest(testClient))
	if r.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
	}
	if ct, cc := headerOf(r, "Content-Type"), headerOf(r, "Cache-Control"); len(ct) != 1 || ct[0] != "application/json" || len(cc) != 1 || cc[0] != "no-store" {
		t.Errorf("Content-Type %v Cache-Control %v", ct, cc)
	}
	b := body(t, r)
	if len(b) != 5 || b["verification_uri"] != testIssuer+"/device" || num(b, "interval") != 5 || num(b, "expires_in") != 540 {
		t.Errorf("answer = %v", b)
	}
	userCode := b["user_code"].(string)
	if len(userCode) != 9 || userCode[4] != '-' || strings.Trim(strings.Replace(userCode, "-", "", 1), "BCDFGHJKLMNPQRSTVWXZ") != "" {
		t.Errorf("user_code = %q", userCode)
	}
	id, dc, _ := e.deviceItem()
	itemID, secret, _ := strings.Cut(b["device_code"].(string), ".")
	if itemID != id || len(secret) != 43 { // 43 characters of base64url are 256 bits
		t.Errorf("device_code = %v for the item %s", b["device_code"], id)
	}
	if dc.GetClientId() != testClient || dc.GetScope() != "openid" || dc.GetTenant() != testTenant || dc.GetState() != "pending" ||
		dc.GetIntervalSeconds() != 5 || !dc.GetCreatedAt().AsTime().Equal(e.clk.now()) || dc.GetLastPollAt() != nil || dc.GetSubject() != "" {
		t.Errorf("item = %v", dc)
	}
	raw, _, _ := e.store.raw("device-code", "", id)
	for name, clear := range map[string]string{
		"the user code": userCode, "the normal form of the user code": strings.Replace(userCode, "-", "", 1), "the secret": secret,
		"the address": deviceAddress, "the user-agent": deviceUserAgent,
	} {
		if bytes.Contains(raw, []byte(clear)) || strings.Contains(id, strings.ToLower(clear)) {
			t.Errorf("%s is in the store in the clear", name)
		}
	}
	if ttl := e.store.ttls[key("device-code", "", id)]; ttl != 10*time.Minute {
		t.Errorf("the item lives for %s", ttl)
	}
}

// deviceRequestFacts opens what the item holds for the approval page.
func (e *env) deviceRequestFacts() *sessionv2alpha1.DeviceRequest {
	e.t.Helper()
	id, dc, _ := e.deviceItem()
	pt, err := e.key.openForTest("cookie", &typev2alpha1.Address{Kind: "device-request", Id: id}, dc.GetSealedRequest())
	if err != nil {
		e.t.Fatal(err)
	}
	return protoOf(e.t, pt, &sessionv2alpha1.DeviceRequest{})
}

// The address and the user-agent of the request are kept for the approval page, sealed to the item, and cut to what is safe to
// show: an address or nothing, and at most 256 printable characters.
func TestTheRequestOfADeviceIsKeptForTheApprovalPageBoundedAndPrintable(t *testing.T) {
	for _, c := range []struct{ name, address, agent, wantAddress, wantAgent string }{
		{"plain", deviceAddress, deviceUserAgent, deviceAddress, deviceUserAgent},
		{"IPv6", "2001:DB8:0:0::7", "x", "2001:db8::7", "x"},
		{"IPv4 in IPv6", "::ffff:198.51.100.7", "x", deviceAddress, "x"},
		{"no address", "", "", "", ""},
		{"not an address", "<b>198.51.100.7</b>", "x", "", "x"},
		{"a zone", "fe80::1%eth0", "x", "", "x"},
		{"control characters", deviceAddress, "a\r\nb\x00c\x1b[31md\x7f", deviceAddress, "abc[31md"},
		{"no ASCII", deviceAddress, "a\u202eb\u00e9", deviceAddress, "ab"},
		{"long", deviceAddress, strings.Repeat("a", 5000), deviceAddress, strings.Repeat("a", 256)},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := deviceEnv(t)
			r := deviceRequest(testClient)
			r.Address, r.UserAgent = c.address, c.agent
			if a := e.device(r); a.GetStatus() != http.StatusOK {
				t.Fatalf("%d %s", a.GetStatus(), a.GetBody())
			}
			if f := e.deviceRequestFacts(); f.GetAddress() != c.wantAddress || f.GetUserAgent() != c.wantAgent {
				t.Errorf("kept %q and %q", f.GetAddress(), f.GetUserAgent())
			}
		})
	}
}

// The grant is off unless the client's declaration turns it on: at the endpoint, and at /token for codes that were issued
// before the setting was taken away. The same client with the setting passes the flow.
//
// verifies: REQ-AUTHN-120
func TestTheDeviceGrantIsOffForAClientThatDoesNotTurnItOn(t *testing.T) {
	e := deviceEnv(t)
	assertOAuth(t, e.device(deviceRequest("no-device")), http.StatusBadRequest, "unauthorized_client")
	if n := e.store.count("device-code", ""); n != 0 {
		t.Fatalf("%d items for a client without the grant", n)
	}
	if e.count("session.device_issue", "device_off") != 1 {
		t.Errorf("records = %v", e.eventCodes())
	}

	// The same client with the setting.
	set := func(on bool) {
		c := clientOf("no-device")
		c.DeviceAuthorization = on
		e.store.put("installation-client", "", c.GetId(), c)
	}
	set(true)
	dc, uc := e.deviceCodes("no-device")
	e.approve(uc)

	// Taken away again: the approved code is not redeemed, and not spent either.
	set(false)
	assertOAuth(t, e.token(pollOf("no-device", dc)), http.StatusBadRequest, "unauthorized_client")
	set(true)
	if r := e.token(pollOf("no-device", dc)); r.GetStatus() != http.StatusOK {
		t.Errorf("the client with the grant: %d %s", r.GetStatus(), r.GetBody())
	}
}

// The endpoint checks the client as the token endpoint does, and the scope as the authorization endpoint does.
func TestTheDeviceEndpointChecksTheClientAndTheScope(t *testing.T) {
	type req = sessionv2alpha1.DeviceAuthorizationRequest
	for _, c := range []struct {
		name   string
		edit   func(*req)
		status int32
		code   string
	}{
		{"an unknown client", func(r *req) { r.ClientId = "nobody" }, http.StatusUnauthorized, "invalid_client"},
		{"no client", func(r *req) { r.ClientId = "" }, http.StatusUnauthorized, "invalid_client"},
		{"an exchange client", func(r *req) { r.ClientId = "exch-app" }, http.StatusUnauthorized, "invalid_client"},
		{"a public client with a secret", func(r *req) { r.ClientSecret = "x" }, http.StatusUnauthorized, "invalid_client"},
		{"a confidential client without its secret", func(r *req) { r.ClientId = confClient }, http.StatusUnauthorized, "invalid_client"},
		{"a confidential client with a wrong one", func(r *req) { r.ClientId, r.ClientSecret = confClient, wrongSecret }, http.StatusUnauthorized, "invalid_client"},
		{"two ways to authenticate", func(r *req) {
			r.ClientId, r.ClientSecret, r.Authorization = confClient, confSecret, basicFor(confClient, confSecret)
		}, http.StatusBadRequest, "invalid_request"},
		{"no scope", func(r *req) { r.Scope = "" }, http.StatusBadRequest, "invalid_scope"},
		{"a scope without openid", func(r *req) { r.Scope = "profile" }, http.StatusBadRequest, "invalid_scope"},
		{"an unknown scope", func(r *req) { r.Scope = "openid everything" }, http.StatusBadRequest, "invalid_scope"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := deviceEnv(t)
			r := deviceRequest(testClient)
			c.edit(r)
			assertOAuth(t, e.device(r), c.status, c.code)
			if n := e.store.count("device-code", ""); n != 0 {
				t.Errorf("%d items for a refused request", n)
			}
			if e.actionCount("session.device_issue") != 1 {
				t.Errorf("records = %v", e.eventCodes())
			}
		})
	}
	t.Run("a confidential client with its secret", func(t *testing.T) {
		e := deviceEnv(t)
		r := deviceRequest("")
		r.Authorization = basicFor(confClient, confSecret)
		a := e.device(r)
		if a.GetStatus() != http.StatusOK {
			t.Fatalf("%d %s", a.GetStatus(), a.GetBody())
		}
		dc := body(t, a)["device_code"].(string)
		e.approve(body(t, a)["user_code"].(string))
		assertOAuth(t, e.token(pollOf(confClient, dc)), http.StatusUnauthorized, "invalid_client")
		if got := e.token(withPost(pollOf(confClient, dc), confSecret)); got.GetStatus() != http.StatusOK {
			t.Errorf("%d %s", got.GetStatus(), got.GetBody())
		}
	})
}

// A user code that is in use is not given out a second time: the create fails, whichever client holds the code, and another
// code is made. When none is free the request fails, and the fact is not recorded as issued.
func TestAUserCodeInUseIsNotGivenOutAgain(t *testing.T) {
	take := func(e *env, times int) *[]string {
		var tried []string
		e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
			a := ops[0].GetAddress()
			if a.GetKind() != "device-code" {
				return
			}
			tried = append(tried, a.GetId())
			if len(tried) <= times {
				s.items[key("device-code", "", a.GetId())] = &storedItem{value: []byte("another device"), version: 1}
			}
		}
		return &tried
	}
	e := deviceEnv(t)
	tried := take(e, 2)
	dc, _ := e.deviceCodes(testClient)
	if len(*tried) != 3 || !strings.HasPrefix(dc, (*tried)[2]+".") {
		t.Errorf("tried %v and gave %s", *tried, dc)
	}
	for _, id := range (*tried)[:2] {
		if raw, _, _ := e.store.raw("device-code", "", id); string(raw) != "another device" {
			t.Error("the item of another device was changed")
		}
	}

	e = deviceEnv(t)
	take(e, 1000)
	if _, err := e.client.DeviceAuthorization(context.Background(), connect.NewRequest(deviceRequest(testClient))); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("err = %v", err)
	}
	if n := e.actionCount("session.device_issue"); n != 0 {
		t.Errorf("%d records of codes that were not given out", n)
	}
}

// A device that keeps to the interval is told to wait. One that polls sooner is told to slow down, and each such poll adds 5
// seconds to the interval, which holds from then on.
//
// verifies: REQ-AUTHN-048
func TestADeviceThatPollsTooSoonIsToldToSlowDown(t *testing.T) {
	e := deviceEnv(t)
	dc, _ := e.deviceCodes(testClient)
	for i, c := range []struct {
		wait     time.Duration
		want     string
		interval uint32
	}{
		{0, "authorization_pending", 5}, // the first poll, right after the codes
		{5 * time.Second, "authorization_pending", 5},
		{4 * time.Second, "authorization_pending", 5}, // a second early is the jitter of a timer
		{3900 * time.Millisecond, "slow_down", 10},
		{5 * time.Second, "slow_down", 15},
		{10 * time.Second, "slow_down", 20},
		{20 * time.Second, "authorization_pending", 20},
		{0, "slow_down", 25},
		{25 * time.Second, "authorization_pending", 25},
	} {
		e.clk.advance(c.wait)
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, c.want)
		if _, it, _ := e.deviceItem(); it.GetIntervalSeconds() != c.interval || !it.GetLastPollAt().AsTime().Equal(e.clk.now()) || it.GetState() != "pending" {
			t.Errorf("poll %d: item %v", i, it)
		}
	}
	// A poll that tells the device to go on is no step of a sign-in: it is not recorded here.
	if n := e.actionCount("session.token"); n != 0 {
		t.Errorf("%d records of polls", n)
	}
}

// Polls that arrive together are no way round the interval: one of them is in time.
//
// verifies: REQ-AUTHN-048
func TestPollsAtTheSameTimeAreOnePollInTime(t *testing.T) {
	e := deviceEnv(t)
	dc, _ := e.deviceCodes(testClient)
	const n = 8
	answers := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := e.client.Token(context.Background(), connect.NewRequest(pollOf(testClient, dc)))
			if err != nil {
				t.Errorf("poll: %v", err)
				return
			}
			answers[i], _ = body(t, res.Msg)["error"].(string)
		}()
	}
	wg.Wait()
	pending := 0
	for _, a := range answers {
		switch a {
		case "authorization_pending":
			pending++
		case "slow_down":
		default:
			t.Errorf("a poll was answered %q", a)
		}
	}
	if pending != 1 {
		t.Errorf("%d of %d polls at one moment were in time: %v", pending, n, answers)
	}
}

// The tokens of a device are the tokens of a sign-in at the browser: one person signs in to one client both ways, and the
// lifetimes, the scopes, the claims and the session chain are the same, apart from the identifiers and the nonce, which a device
// has no way to send. The question to policy is the same too. Both answers come from one function (issue).
//
// verifies: REQ-AUTHN-119
func TestADeviceGetsTheTokensOfASignInAtTheBrowser(t *testing.T) {
	e := newEnv(t, func(o *options) {
		o.client.DeviceAuthorization = true
		o.boundary.AcrValuesSupported = supportedACRs
	})
	upstreamSays(e, strp(acrMFA))
	loop, _ := e.redeemed()
	loopAsked := e.policy.requests()

	dc, uc := e.deviceCodes(testClient)
	assertOAuth(t, e.poll(dc), http.StatusBadRequest, "authorization_pending")
	e.approve(uc)
	r := e.poll(dc)
	if r.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
	}
	dev := body(t, r)
	devAsked := e.policy.requests()

	if len(loop) != len(dev) || loop["scope"] != dev["scope"] || loop["expires_in"] != dev["expires_in"] || loop["token_type"] != dev["token_type"] {
		t.Errorf("the answers differ: %v and %v", loop, dev)
	}
	claimsOf := func(b map[string]any, name string) (string, map[string]any) {
		typ, c := tokenClaims(t, b[name].(string))
		for _, own := range []string{"jti", "sid", "nonce", "at_hash"} {
			delete(c, own)
		}
		return typ, c
	}
	for _, name := range []string{"id_token", "access_token"} {
		lt, lc := claimsOf(loop, name)
		dt, dc := claimsOf(dev, name)
		if lt != dt || !reflect.DeepEqual(lc, dc) {
			t.Errorf("%s: %s %v at the browser, %s %v at the device", name, lt, lc, dt, dc)
		}
	}
	_, idClaims := tokenClaims(t, dev["id_token"].(string))
	if _, has := idClaims["nonce"]; has {
		t.Error("the ID token of a device has a nonce that nobody sent")
	}

	chainOf := func(b map[string]any) (*sessionv2alpha1.SessionChain, *sessionv2alpha1.SignInFacts, time.Duration) {
		sid := sidOf(b["refresh_token"].(string))
		c, _, ok := e.chain(sid)
		if !ok {
			t.Fatalf("no chain %s", sid)
		}
		pt, err := e.key.openForTest("chain", &typev2alpha1.Address{Kind: "session-chain", Tenant: testTenant, Id: sid}, c.GetSealedFacts())
		if err != nil {
			t.Fatal(err)
		}
		facts := protoOf(t, pt, &sessionv2alpha1.SignInFacts{})
		if len(facts.GetRefreshSalt()) != 32 || len(c.GetRefreshHash()) == 0 {
			t.Errorf("chain %s has no refresh salt or no refresh hash", sid)
		}
		c.SealedFacts, c.RefreshHash, facts.RefreshSalt = nil, nil, nil // random in every chain
		return c, facts, e.store.ttls[key("session-chain", testTenant, sid)]
	}
	lc, lfacts, lttl := chainOf(loop)
	dchain, dfacts, dttl := chainOf(dev)
	// The one difference: the sign-in at the browser has a browser session, which its chain names, and a device has none.
	if lc.GetBrowserSession() == "" || dchain.GetBrowserSession() != "" {
		t.Errorf("browser session %q at the browser, %q at the device", lc.GetBrowserSession(), dchain.GetBrowserSession())
	}
	lc.BrowserSession = ""
	if !proto.Equal(lc, dchain) || !proto.Equal(lfacts, dfacts) || lttl != dttl {
		t.Errorf("chains differ:\n%v %v %s\n%v %v %s", lc, lfacts, lttl, dchain, dfacts, dttl)
	}
	if a, b := loopAsked[len(loopAsked)-1], devAsked[len(devAsked)-1]; !proto.Equal(a, b) {
		t.Errorf("policy was asked\n%v at the browser\n%v at the device", a, b)
	}
	// And it goes on as any session does.
	if r := e.token(refreshRequest(dev["refresh_token"].(string))); r.GetStatus() != http.StatusOK {
		t.Errorf("refresh: %d %s", r.GetStatus(), r.GetBody())
	}
}

// Policy decides when the device redeems, as it does for an authorization code: an approval is no decision. A person who is held
// after the approval, or who lost the grant, gets no token, and nor does one whose sign-in is over.
func TestPolicyIsAskedWhenTheDeviceRedeems(t *testing.T) {
	t.Run("a held person", func(t *testing.T) {
		e := deviceEnv(t)
		dc, uc := e.deviceCodes(testClient)
		a := e.approve(uc)
		asked := len(e.policy.requests())
		e.store.putRaw("person-hold", testTenant, a.Subject, []byte{1})
		e.policy.decide = func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
			return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-held", Digest: "digest-1"}, nil
		}
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "invalid_grant")
		reqs := e.policy.requests()
		if len(reqs) != asked+1 || reqs[asked].GetPerson().GetState() != "held" {
			t.Errorf("policy was asked %d times more", len(reqs)-asked)
		}
		if e.store.count("session-chain", testTenant) != 0 || e.count("session.token", "held") != 1 {
			t.Errorf("records = %v", e.eventCodes())
		}
	})
	t.Run("a sign-in that is over", func(t *testing.T) {
		e := deviceEnv(t)
		dc, uc := e.deviceCodes(testClient)
		a := e.approval()
		a.AuthenticatedAt = e.clk.now().Add(-12 * time.Hour)
		if err := e.svc.ApproveDevice(context.Background(), uc, a); err != nil {
			t.Fatal(err)
		}
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "invalid_grant")
		if e.store.count("session-chain", testTenant) != 0 {
			t.Error("a session was made from a sign-in that is over")
		}
	})
}

// A denial ends it: the device is told, every time it asks, and nobody can approve it any more.
func TestADeniedDeviceIsToldSo(t *testing.T) {
	e := deviceEnv(t)
	dc, uc := e.deviceCodes(testClient)
	a := e.approval()
	if err := e.svc.DenyDevice(context.Background(), uc, a.Subject); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "access_denied")
	}
	if err := e.svc.ApproveDevice(context.Background(), uc, a); !errors.Is(err, sessiond.ErrUserCode) {
		t.Errorf("approve after deny: %v", err)
	}
	if e.store.count("session-chain", testTenant) != 0 {
		t.Error("a session was made")
	}
}

// The codes end before 10 minutes: expires_in says when, a poll after it is told expired_token, however often it asks, the
// user code is refused, an approved code is not redeemed, and nothing that is written to the item makes it live longer.
//
// It is the part of the requirement that needs no approval page.
//
// verifies: REQ-AUTHN-049
func TestTheCodesOfADeviceExpire(t *testing.T) {
	e := deviceEnv(t)
	dc, uc := e.deviceCodes(testClient)
	id, _, _ := e.deviceItem()
	made := e.clk.now()
	for e.clk.now().Sub(made) < 8*time.Minute {
		e.clk.advance(time.Minute)
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "authorization_pending")
		if end := e.clk.now().Add(e.store.ttls[key("device-code", "", id)]); end.After(made.Add(10 * time.Minute)) {
			t.Fatalf("the item now lives until %s after it was made", end.Sub(made))
		}
	}
	e.approve(uc)
	e.clk.advance(time.Minute) // 540 s after the codes were made
	for range 2 {
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "expired_token")
	}
	if n := e.actionCount("session.device_expire"); n != 1 {
		t.Errorf("the end is recorded %d times", n)
	}
	e.clk.advance(time.Minute) // the store has dropped the item
	assertOAuth(t, e.poll(dc), http.StatusBadRequest, "invalid_grant")
	if n := e.store.count("device-code", ""); n != 0 {
		t.Errorf("%d items live after 10 minutes", n)
	}
	if e.store.count("session-chain", testTenant) != 0 {
		t.Error("a session was made")
	}

	e = deviceEnv(t)
	_, uc = e.deviceCodes(testClient)
	e.clk.advance(9 * time.Minute)
	a := sessiond.DeviceApproval{Subject: "someone", AuthenticatedAt: e.clk.now()}
	if err := e.svc.ApproveDevice(context.Background(), uc, a); !errors.Is(err, sessiond.ErrUserCode) {
		t.Errorf("approve after the end: %v", err)
	}
	if err := e.svc.DenyDevice(context.Background(), uc, a.Subject); !errors.Is(err, sessiond.ErrUserCode) {
		t.Errorf("deny after the end: %v", err)
	}
}

// A clock that steps back does not lengthen the life of a code, nor does it hold a device to an interval that never ends.
func TestAClockThatStepsBackDoesNotLengthenADeviceCode(t *testing.T) {
	t.Run("within what replicas may differ", func(t *testing.T) {
		e := deviceEnv(t)
		dc, _ := e.deviceCodes(testClient)
		id, _, _ := e.deviceItem()
		e.clk.advance(-5 * time.Second)
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "authorization_pending")
		if ttl := e.store.ttls[key("device-code", "", id)]; ttl > 10*time.Minute {
			t.Errorf("the item is written for %s, which the store refuses", ttl)
		}
	})
	t.Run("before the codes were made", func(t *testing.T) {
		e := deviceEnv(t)
		dc, uc := e.deviceCodes(testClient)
		e.approve(uc)
		e.clk.advance(-10 * time.Second)
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "expired_token")
		// The end holds when the clock is right again, though the codes would be young by it.
		e.clk.advance(10 * time.Second)
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "expired_token")
		if e.store.count("session-chain", testTenant) != 0 {
			t.Error("a session was made")
		}
	})
	t.Run("before the last poll", func(t *testing.T) {
		e := deviceEnv(t)
		dc, _ := e.deviceCodes(testClient)
		e.clk.advance(5 * time.Minute)
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "authorization_pending")
		e.clk.advance(-4 * time.Minute)
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "authorization_pending")
	})
}

// A guess learns nothing and changes nothing: an unknown code, a wrong secret and another client's code are one answer, the
// item is as it was, and the device it belongs to goes on. That holds for an approved code too.
func TestAGuessOfADeviceCodeLearnsAndChangesNothing(t *testing.T) {
	e := deviceEnv(t)
	dc, uc := e.deviceCodes(testClient)
	id, secret, _ := strings.Cut(dc, ".")
	guesses := map[string]*sessionv2alpha1.TokenRequest{
		"a wrong secret":        pollOf(testClient, id+"."+strings.Repeat("A", 43)),
		"an unknown item":       pollOf(testClient, strings.Repeat("a", 52)+"."+secret),
		"another client's code": pollOf(otherDevice, dc),
		"no secret":             pollOf(testClient, id),
		"the user code":         pollOf(testClient, uc),
		"another shape":         pollOf(testClient, "a/b."+secret),
	}
	try := func(state string) {
		_, _, before := e.deviceItem()
		want := e.token(guesses["an unknown item"])
		assertOAuth(t, want, http.StatusBadRequest, "invalid_grant")
		for name, g := range guesses {
			sameAnswer(t, state+": "+name, e.token(g), want)
		}
		if _, it, after := e.deviceItem(); after != before || it.GetState() != state {
			t.Errorf("%s: a guess wrote the item: version %d to %d, %v", state, before, after, it)
		}
	}
	try("pending")
	assertOAuth(t, e.poll(dc), http.StatusBadRequest, "authorization_pending")
	e.approve(uc)
	try("approved")
	if r := e.poll(dc); r.GetStatus() != http.StatusOK {
		t.Fatalf("the device after the guesses: %d %s", r.GetStatus(), r.GetBody())
	}
	// A used code of another client is no news to a guesser either, and does not end the session.
	assertOAuth(t, e.token(pollOf(otherDevice, dc)), http.StatusBadRequest, "invalid_grant")
	if n := e.store.count("session-chain", testTenant); n != 1 {
		t.Errorf("%d sessions after a guess at a used code", n)
	}

	for _, malformed := range []string{"", "a\nb", strings.Repeat("a", 513)} {
		assertOAuth(t, e.poll(malformed), http.StatusBadRequest, "invalid_request")
	}
}

// Of redemptions at the same time one gives a token. The others, which found the code unused and came to write after it,
// are told to slow down, and the session lives.
//
// verifies: REQ-SESS-082
func TestADeviceCodeIsRedeemedOnceUnderConcurrency(t *testing.T) {
	e := deviceEnv(t)
	dc, uc := e.deviceCodes(testClient)
	e.approve(uc)
	const n = 8
	// Every poll reads the code before any of them writes: each waits with its first signature for all the others.
	var signing atomic.Int32
	all := make(chan struct{})
	e.signer.hook(func(context.Context) error {
		if signing.Add(1) == n {
			close(all)
		}
		<-all
		return nil
	})
	answers := make([]map[string]any, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := e.client.Token(context.Background(), connect.NewRequest(pollOf(testClient, dc)))
			if err != nil {
				t.Errorf("poll: %v", err)
				return
			}
			answers[i] = body(t, res.Msg)
		}()
	}
	wg.Wait()
	tokens := 0
	for _, a := range answers {
		if a["access_token"] != nil {
			tokens++
		} else if a["error"] != "slow_down" {
			t.Errorf("a losing redemption was answered %v", a)
		}
	}
	if tokens != 1 {
		t.Errorf("%d of %d redemptions gave a token", tokens, n)
	}
	if n := e.store.count("session-chain", testTenant); n != 1 {
		t.Errorf("%d sessions, want 1", n)
	}
	if got := e.count("session.token", "concurrent_poll"); got != n-1 {
		t.Errorf("%d refusals for a concurrent poll, want %d", got, n-1)
	}
}

// pollTwiceAtOnce makes a second poll read the code while the first one signs, lets the first write, and then the second.
func (e *env) pollTwiceAtOnce(dc string) (first, second *pending) {
	e.t.Helper()
	var signing atomic.Int32
	in := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	out := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	e.signer.hook(func(context.Context) error {
		// The first signature of each of the two waits; the ones after it do not.
		if i := int(signing.Add(1)) - 1; i < 2 {
			close(in[i])
			<-out[i]
		}
		return nil
	})
	first = e.ask(context.Background(), pollOf(testClient, dc))
	<-in[0]
	second = e.ask(context.Background(), pollOf(testClient, dc))
	<-in[1]
	close(out[0])
	first.wait()
	close(out[1])
	second.wait()
	e.signer.hook(nil)
	return first, second
}

// A second poll while the first one signs is told to slow down: the device gets its tokens and keeps its session.
//
// verifies: REQ-SESS-082
func TestAPollWhileAnotherSignsIsToldToSlowDown(t *testing.T) {
	e := deviceEnv(t)
	dc, uc := e.deviceCodes(testClient)
	e.approve(uc)
	first, second := e.pollTwiceAtOnce(dc)
	if first.status != http.StatusOK {
		t.Fatalf("the first poll: %d %v", first.status, first.body)
	}
	if second.status != http.StatusBadRequest || second.body["error"] != "slow_down" {
		t.Fatalf("the second poll: %d %v", second.status, second.body)
	}
	rt := first.body["refresh_token"].(string)
	if !e.chainExists(sidOf(rt)) || e.actionCount("session.chain.end") != 0 {
		t.Fatal("the session was ended")
	}
	if r := e.token(refreshRequest(rt)); r.GetStatus() != http.StatusOK {
		t.Errorf("the refresh: %d %s", r.GetStatus(), r.GetBody())
	}
}

// A poll after the code was used is a second redemption all the same, also after one that was told to slow down.
//
// verifies: REQ-SESS-082
func TestAPollAfterTheCodeWasUsedEndsTheSession(t *testing.T) {
	e := deviceEnv(t)
	dc, uc := e.deviceCodes(testClient)
	e.approve(uc)
	first, _ := e.pollTwiceAtOnce(dc)
	sid := sidOf(first.body["refresh_token"].(string))
	assertOAuth(t, e.poll(dc), http.StatusBadRequest, "invalid_grant")
	if e.chainExists(sid) {
		t.Error("the session survives a poll with its used code")
	}
	if e.count("session.token", "reuse") != 1 || e.actionCount("session.chain.end") != 1 {
		t.Errorf("records = %v", e.eventCodes())
	}
}

// A used code that its client presents again ends the session that it began, as an authorization code does (RFC 6749 section
// 4.1.2): two holders of one code are a leak.
func TestAUsedDeviceCodeEndsItsSession(t *testing.T) {
	e := deviceEnv(t)
	dc, uc := e.deviceCodes(testClient)
	e.approve(uc)
	first := e.poll(dc)
	if first.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", first.GetStatus(), first.GetBody())
	}
	sid := sidOf(body(t, first)["refresh_token"].(string))
	if _, it, _ := e.deviceItem(); it.GetState() != "used" || it.GetSessionId() != sid {
		t.Errorf("item = %v", it)
	}
	assertOAuth(t, e.poll(dc), http.StatusBadRequest, "invalid_grant")
	if e.chainExists(sid) {
		t.Error("the session survives a second redemption of its code")
	}
	if e.count("session.token", "reuse") != 1 || e.actionCount("session.chain.end") != 1 {
		t.Errorf("records = %v", e.eventCodes())
	}
}

// The spent item and the session are one write, so neither is there without the other.
func TestADeviceCodeIsSpentWithTheSessionItBegins(t *testing.T) {
	e := deviceEnv(t)
	dc, uc := e.deviceCodes(testClient)
	e.approve(uc)
	before := len(e.store.writes)
	if r := e.poll(dc); r.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
	}
	writes := e.store.writes[before:]
	if len(writes) != 1 || len(writes[0]) != 2 || writes[0][0].GetAddress().GetKind() != "device-code" || writes[0][1].GetAddress().GetKind() != "session-chain" {
		t.Errorf("writes = %v", writes)
	}
}

// Of two decisions on one user code one is made, and a poll that lands between the read and the write of a decision does not
// lose it.
func TestOneDecisionIsMadeOnAUserCode(t *testing.T) {
	t.Run("two at the same time", func(t *testing.T) {
		e := deviceEnv(t)
		dc, uc := e.deviceCodes(testClient)
		a := e.approval()
		const n = 8
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if i%2 == 0 {
					errs[i] = e.svc.ApproveDevice(context.Background(), uc, a)
				} else {
					errs[i] = e.svc.DenyDevice(context.Background(), uc, a.Subject)
				}
			}()
		}
		wg.Wait()
		approved := false
		made := 0
		for i, err := range errs {
			switch {
			case err == nil:
				made, approved = made+1, i%2 == 0
			case !errors.Is(err, sessiond.ErrUserCode):
				t.Errorf("decision %d: %v", i, err)
			}
		}
		if made != 1 {
			t.Fatalf("%d of %d decisions were made", made, n)
		}
		if n := e.actionCount("session.device_approve") + e.actionCount("session.device_deny"); n != 1 {
			t.Errorf("%d decisions are recorded", n)
		}
		if r := e.poll(dc); (r.GetStatus() == http.StatusOK) != approved {
			t.Errorf("approved %v, and the device was answered %d %s", approved, r.GetStatus(), r.GetBody())
		}
	})
	t.Run("a poll in between", func(t *testing.T) {
		e := deviceEnv(t)
		dc, uc := e.deviceCodes(testClient)
		a := e.approval()
		var once sync.Once
		e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
			if ops[0].GetAddress().GetKind() != "device-code" {
				return
			}
			once.Do(func() {
				k := key("device-code", "", ops[0].GetAddress().GetId())
				it := protoOf(t, s.items[k].value, &sessionv2alpha1.DeviceCode{})
				it.LastPollAt, it.IntervalSeconds = timestampOf(e.clk.now()), 10
				raw, _ := proto.Marshal(it)
				s.items[k] = &storedItem{value: raw, version: s.items[k].version + 1, expires: s.items[k].expires}
			})
		}
		if err := e.svc.ApproveDevice(context.Background(), strings.ToLower(uc), a); err != nil {
			t.Fatal(err)
		}
		if _, it, _ := e.deviceItem(); it.GetState() != "approved" || it.GetIntervalSeconds() != 10 {
			t.Errorf("item = %v", it)
		}
		if r := e.poll(dc); r.GetStatus() != http.StatusOK {
			t.Errorf("%d %s", r.GetStatus(), r.GetBody())
		}
	})
	t.Run("a user code nobody waits under", func(t *testing.T) {
		e := deviceEnv(t)
		for _, typed := range []string{"BCDF-GHJK", "", "not a code", "BCDF-GHJKL"} {
			if err := e.svc.DenyDevice(context.Background(), typed, "someone"); !errors.Is(err, sessiond.ErrUserCode) {
				t.Errorf("%q: %v", typed, err)
			}
		}
		if n := len(e.records()); n != 0 {
			t.Errorf("%d records", n)
		}
	})
}

// Each step is one record that names the client and, once a person decides, the person by a pseudonym. No record and no log
// line holds a code, the address or the user-agent. A code that ends while its device no longer polls has no record of its end.
//
// verifies: REQ-AUTHN-121
func TestTheStepsOfADeviceAuthorizationAreRecordedWithoutTheCodes(t *testing.T) {
	e := deviceEnv(t)
	var secrets []string
	issue := func() (dc, uc string) {
		dc, uc = e.deviceCodes(testClient)
		id, secret, _ := strings.Cut(dc, ".")
		secrets = append(secrets, id, secret, uc, strings.Replace(uc, "-", "", 1))
		return dc, uc
	}
	_, raw := logLines(t, func() {
		dc, uc := issue()
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "authorization_pending")
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "slow_down")
		a := e.approve(uc)
		if r := e.poll(dc); r.GetStatus() != http.StatusOK {
			t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
		}
		dc, uc = issue()
		if err := e.svc.DenyDevice(context.Background(), uc, a.Subject); err != nil {
			t.Fatal(err)
		}
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "access_denied")
		dc, _ = issue()
		assertOAuth(t, e.token(pollOf(testClient, dc[:53]+strings.Repeat("A", 43))), http.StatusBadRequest, "invalid_grant")
		e.clk.advance(9 * time.Minute)
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "expired_token")
	})
	for action, want := range map[string]int{
		"session.device_issue": 3, "session.device_approve": 1, "session.device_deny": 1, "session.device_expire": 1,
	} {
		if n := e.actionCount(action); n != want {
			t.Errorf("%d records of %s, want %d", n, action, want)
		}
	}
	for _, action := range []string{"session.device_approve", "session.device_deny"} {
		un, _ := e.lastRecord(action)["unmapped"].(map[string]any)
		if f, _ := un["sluis"].(map[string]any); f["client_id"] != testClient {
			t.Errorf("%s names the client %v", action, f)
		}
	}
	var redeemed map[string]any
	for _, r := range e.records() {
		if un, _ := r["unmapped"].(map[string]any); un != nil {
			if f, _ := un["sluis"].(map[string]any); f["grant_type"] == "device_code" {
				redeemed = f
			}
		}
	}
	if redeemed == nil || redeemed["sid"] == nil || redeemed["pkce"] != nil {
		t.Errorf("the redemption is recorded as %v", redeemed)
	}
	all := raw
	for _, r := range e.transport.records() {
		all += string(r)
	}
	for _, s := range append(secrets, deviceAddress, deviceUserAgent) {
		if strings.Contains(all, s) {
			t.Errorf("%q is in a record or a log line", s)
		}
	}
}

// What cannot be recorded is not given out, and what a dependency cannot answer is no answer about the code.
func TestADeviceAuthorizationFailsClosed(t *testing.T) {
	down := connect.NewError(connect.CodeUnavailable, nil)
	t.Run("the codes, when the audit is down", func(t *testing.T) {
		e := deviceEnv(t)
		e.transport.err = down
		if _, err := e.client.DeviceAuthorization(context.Background(), connect.NewRequest(deviceRequest(testClient))); connect.CodeOf(err) != connect.CodeUnavailable {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("the tokens, when the audit is down", func(t *testing.T) {
		e := deviceEnv(t)
		dc, uc := e.deviceCodes(testClient)
		e.approve(uc)
		e.transport.err = down
		if _, err := e.client.Token(context.Background(), connect.NewRequest(pollOf(testClient, dc))); connect.CodeOf(err) != connect.CodeUnavailable {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("an approval, when the audit is down", func(t *testing.T) {
		e := deviceEnv(t)
		_, uc := e.deviceCodes(testClient)
		a := e.approval()
		e.transport.err = down
		if err := e.svc.ApproveDevice(context.Background(), uc, a); connect.CodeOf(err) != connect.CodeUnavailable {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a poll, when the store takes no write", func(t *testing.T) {
		e := deviceEnv(t)
		dc, _ := e.deviceCodes(testClient)
		e.store.failWrites = refusal.New(connect.CodeUnavailable, "engine", "")
		if _, err := e.client.Token(context.Background(), connect.NewRequest(pollOf(testClient, dc))); connect.CodeOf(err) != connect.CodeUnavailable {
			t.Errorf("err = %v", err)
		}
	})
}
