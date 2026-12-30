//go:build sluis_test

package sessiond_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

const (
	logoutKindName = "logout-delivery"
	logoutEventURI = "http://schemas.openid.net/event/backchannel-logout"
	// silentApp is a second client, which registers no logout address unless a test gives it one.
	silentApp = "other-app"
)

// receivedLogout is one request as the client's endpoint saw it.
type receivedLogout struct {
	method, contentType, path string
	form                      url.Values
}

// receiver is the logout endpoint of a client.
type receiver struct {
	*httptest.Server
	mu     sync.Mutex
	got    []receivedLogout
	answer func(n int, w http.ResponseWriter, r *http.Request) // n counts from 1; nil answers 200
}

func newReceiver(t *testing.T) *receiver {
	t.Helper()
	r := &receiver{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		form, _ := url.ParseQuery(string(b))
		r.mu.Lock()
		r.got = append(r.got, receivedLogout{req.Method, req.Header.Get("Content-Type"), req.URL.Path, form})
		n, answer := len(r.got), r.answer
		r.mu.Unlock()
		if answer != nil {
			answer(n, w, req)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) uri() string { return r.URL + "/logout" }

func (r *receiver) requests() []receivedLogout {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]receivedLogout(nil), r.got...)
}

func status(code int) func(int, http.ResponseWriter, *http.Request) {
	return func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

// hang holds every request until the test ends or the sender gives up.
func hang(t *testing.T) func(int, http.ResponseWriter, *http.Request) {
	t.Helper()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	return func(_ int, _ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
}

// backchannelEnv is an env whose test client registered the logout address.
func backchannelEnv(t *testing.T, uri string, mutate ...func(*options)) *env {
	t.Helper()
	return newEnv(t, func(o *options) {
		o.client.BackchannelLogoutUri = uri
		o.extra = []*configv2alpha1.InstallationClient{clientOf(silentApp)}
		for _, m := range mutate {
			m(o)
		}
	})
}

// againAt is again for another client of the same browser session.
func (e *env) againAt(p *pageBrowser, client string) (string, authorizeParams) {
	e.t.Helper()
	upstream, r, params := p.ask(func(r *sessionv2alpha1.AuthorizeRequest) { r.ClientId = client })
	code := location(e.t, r).Query().Get("code")
	if upstream || code == "" {
		e.t.Fatalf("the session did not answer: %s", location(e.t, r))
	}
	return code, params
}

// signedOut signs alice in at the test client, signs the browser out, and returns the sid of the ID token.
func (e *env) signedOut() string {
	e.t.Helper()
	p, rt := e.signedInWithToken("alice")
	sid, _, _ := strings.Cut(rt, ".")
	e.wantPage(p.signOutPage(), http.StatusOK, "signout")
	e.wantPage(p.signOut(), http.StatusOK, "signed-out")
	return sid
}

func (e *env) notices() []string { return e.store.ids(logoutKindName, "") }

// owed are the sids of the items that are still to be sent.
func (e *env) owed() []string {
	return slices.DeleteFunc(e.notices(), func(sid string) bool { return e.notice(sid).GetState() != "pending" })
}

func (e *env) notice(sid string) *sessionv2alpha1.LogoutDelivery {
	e.t.Helper()
	b, _, ok := e.store.raw(logoutKindName, "", sid)
	if !ok {
		e.t.Fatalf("no delivery for %s", sid)
	}
	return protoOf(e.t, b, &sessionv2alpha1.LogoutDelivery{})
}

func (e *env) deliver() { e.svc.DeliverLogouts(context.Background()) }

// logoutClaimsOf verifies a logout token as a relying party does, against the key set of signer, and returns its claims.
func (e *env) logoutClaimsOf(r receivedLogout) map[string]any {
	e.t.Helper()
	if r.method != http.MethodPost || r.contentType != "application/x-www-form-urlencoded" {
		e.t.Fatalf("request: %s %q", r.method, r.contentType)
	}
	if len(r.form) != 1 || len(r.form["logout_token"]) != 1 {
		e.t.Fatalf("form: %v", r.form)
	}
	jws, err := jose.ParseSignedCompact(r.form.Get("logout_token"), []jose.SignatureAlgorithm{jose.ES384})
	if err != nil {
		e.t.Fatal(err)
	}
	h := jws.Signatures[0].Header
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != "logout+jwt" {
		e.t.Fatalf("typ %q", typ)
	}
	e.signer.mu.Lock()
	key := e.signer.signingKey().PublicKey
	e.signer.mu.Unlock()
	payload, err := jws.Verify(&key)
	if err != nil {
		e.t.Fatalf("the signature does not verify: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		e.t.Fatal(err)
	}
	return claims
}

// noAddressIn fails when the text holds the address of the receiver or a logout token.
func noAddressIn(t *testing.T, where, text string, r *receiver) {
	t.Helper()
	host := strings.TrimPrefix(r.URL, "http://")
	for _, s := range []string{host, "/logout", "logout_token", "eyJ"} {
		if strings.Contains(text, s) {
			t.Errorf("%s holds %q: %s", where, s, text)
		}
	}
}

func (e *env) logoutRecords() []map[string]any {
	var out []map[string]any
	for _, r := range e.records() {
		if md, _ := r["metadata"].(map[string]any); md["event_code"] == sessiond.ActionLogoutDelivery {
			out = append(out, r)
		}
	}
	return out
}

// The person's sign-out tells the client that registered an address, and no other. The item in the store names the client
// and the sid and holds no subject and no account; the token has the claims of a logout token and no other, verifies against
// the key set, and lives two minutes; a 2xx ends the delivery, which the audit log records.
//
// verifies: REQ-SESS-009, REQ-SESS-053
func TestSignOutTellsTheClientThatRegisteredAnAddress(t *testing.T) {
	v := loadClaimsVectors(t)
	r := newReceiver(t)
	e := backchannelEnv(t, r.uri())
	p, rt := e.signedInWithToken("alice")
	sid, _, _ := strings.Cut(rt, ".")
	code, params := e.againAt(p, silentApp)
	e.redeem(code, params)

	_, raw := logLines(t, func() {
		e.wantPage(p.signOutPage(), http.StatusOK, "signout")
		e.wantPage(p.signOut(), http.StatusOK, "signed-out")
		if got := e.owed(); !slices.Equal(got, []string{sid}) {
			t.Fatalf("deliveries %v, want one for %s", got, sid)
		}
		n := e.notice(sid)
		if n.GetClientId() != testClient || n.GetSid() != sid || n.GetState() != "pending" || n.GetAttempts() != 0 {
			t.Errorf("delivery: %v", n)
		}
		if got := n.GetExpiresAt().AsTime().Sub(e.clk.now()); got != 24*time.Hour {
			t.Errorf("the delivery ends in %v", got)
		}
		if ttl := e.store.ttls[key(logoutKindName, "", sid)]; ttl != 24*time.Hour {
			t.Errorf("ttl %v", ttl)
		}
		if b, _, _ := e.store.raw(logoutKindName, "", sid); strings.Contains(string(b), "alice") || strings.Contains(string(b), "/logout") {
			t.Errorf("the item holds a person or an address: %q", b)
		}
		if len(r.requests()) != 0 {
			t.Fatal("the sign-out called the client itself")
		}
		e.deliver()
	})
	noAddressIn(t, "the log", raw, r)

	got := r.requests()
	if len(got) != 1 {
		t.Fatalf("%d requests", len(got))
	}
	claims := e.logoutClaimsOf(got[0])
	var names []string
	for c := range claims {
		names = append(names, c)
	}
	want := slices.Clone(v.Claims["logout"].Required)
	sort.Strings(names)
	sort.Strings(want)
	if !slices.Equal(names, want) {
		t.Errorf("claims %v, want %v", names, want)
	}
	iat := int64(claims["iat"].(float64))
	if iat != e.clk.now().Unix() || int64(claims["exp"].(float64)) != iat+120 {
		t.Errorf("iat %v exp %v", claims["iat"], claims["exp"])
	}
	if claims["iss"] != testIssuer || claims["aud"] != testClient || claims["sid"] != sid || claims["jti"] == "" {
		t.Errorf("claims %v", claims)
	}
	events, _ := json.Marshal(claims["events"])
	if string(events) != `{"`+logoutEventURI+`":{}}` {
		t.Errorf("events %s", events)
	}
	if len(e.owed()) != 0 || e.notice(sid).GetState() != "done" {
		t.Error("a delivered item is still owed")
	}
	records := e.logoutRecords()
	if len(records) != 1 {
		t.Fatalf("%d records of the delivery: %v", len(records), e.eventCodes())
	}
	text := string(mustJSON(records[0]))
	if !strings.Contains(text, sid) || !strings.Contains(text, testClient) || records[0]["status_id"] != float64(1) {
		t.Errorf("record %s", text)
	}
	noAddressIn(t, "the record", text, r)
}

// An answer of 500 is retried after a wait, each time with a token of its own; before the wait is over nothing is sent.
//
// verifies: REQ-SESS-010
func TestAFailedDeliveryIsRetriedWithANewTokenAfterAWait(t *testing.T) {
	r := newReceiver(t)
	r.answer = func(n int, w http.ResponseWriter, _ *http.Request) {
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	e := backchannelEnv(t, r.uri())
	sid := e.signedOut()

	for attempt, base := range []time.Duration{10 * time.Second, 20 * time.Second} {
		e.deliver()
		e.deliver() // not due again
		if n := len(r.requests()); n != attempt+1 {
			t.Fatalf("%d requests after attempt %d", n, attempt+1)
		}
		item := e.notice(sid)
		wait := item.GetNextAttempt().AsTime().Sub(e.clk.now())
		if item.GetState() != "pending" || item.GetAttempts() != uint32(attempt+1) || wait < base*4/5 || wait >= base*6/5 {
			t.Fatalf("after attempt %d: %v, wait %v", attempt+1, item, wait)
		}
		e.clk.advance(wait - time.Millisecond)
		e.deliver()
		if n := len(r.requests()); n != attempt+1 {
			t.Fatal("an attempt before it was due")
		}
		e.clk.advance(time.Millisecond)
	}
	e.deliver()
	got := r.requests()
	if item := e.notice(sid); len(got) != 3 || item.GetState() != "done" || item.GetAttempts() != 3 {
		t.Fatalf("%d requests, item %v", len(got), item)
	}
	seen := map[any]bool{}
	for _, g := range got {
		seen[e.logoutClaimsOf(g)["jti"]] = true
	}
	if len(seen) != 3 {
		t.Errorf("%d token ids for 3 attempts", len(seen))
	}
}

// A 400 says that the client refused the token: no retry, dead at once, counted and recorded; the item stays until it
// ends.
//
// verifies: REQ-SESS-021
func TestARefusedTokenIsGivenUpAtOnce(t *testing.T) {
	r := newReceiver(t)
	r.answer = func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"answer-of-the-client"}`)
	}
	e := backchannelEnv(t, r.uri())
	sid := e.signedOut()
	if !strings.Contains(e.svc.Metrics(), "\nsluis_logout_dead_letter_total 0\n") {
		t.Fatalf("metrics: %s", e.svc.Metrics())
	}
	_, raw := logLines(t, e.deliver)
	item := e.notice(sid)
	if item.GetState() != "dead" || item.GetAttempts() != 1 {
		t.Fatalf("item %v", item)
	}
	if !strings.Contains(e.svc.Metrics(), "\nsluis_logout_dead_letter_total 1\n") {
		t.Errorf("metrics: %s", e.svc.Metrics())
	}
	records := e.logoutRecords()
	if len(records) != 1 || records[0]["status_id"] != float64(2) {
		t.Fatalf("records %v", records)
	}
	text := string(mustJSON(records[0]))
	if !strings.Contains(text, "refused") || !strings.Contains(text, sid) || !strings.Contains(text, testClient) {
		t.Errorf("record %s", text)
	}
	noAddressIn(t, "the record", text, r)
	noAddressIn(t, "the log", raw, r)
	if strings.Contains(raw+text, "answer-of-the-client") {
		t.Error("the answer of the client is kept")
	}
	e.clk.advance(23 * time.Hour)
	e.deliver()
	if len(r.requests()) != 1 || len(e.notices()) != 1 {
		t.Errorf("%d requests, %d items", len(r.requests()), len(e.notices()))
	}
	e.clk.advance(time.Hour)
	if len(e.notices()) != 0 {
		t.Error("the dead item outlives its 24 hours")
	}
}

// A client that never answers well is given up after the last attempt, hours before the item ends, and once.
//
// verifies: REQ-SESS-010, REQ-SESS-021
func TestADeliveryThatNeverSucceedsIsGivenUpAndCountedOnce(t *testing.T) {
	r := newReceiver(t)
	r.answer = status(http.StatusServiceUnavailable)
	e := backchannelEnv(t, r.uri())
	sid := e.signedOut()
	ends := e.clk.now().Add(24 * time.Hour)
	for range 100 {
		e.deliver()
		item := e.notice(sid)
		if item.GetState() == "dead" {
			break
		}
		e.clk.advance(item.GetNextAttempt().AsTime().Sub(e.clk.now()))
	}
	item := e.notice(sid)
	if item.GetState() != "dead" || item.GetAttempts() != 20 || len(r.requests()) != 20 {
		t.Fatalf("item %v after %d requests", item, len(r.requests()))
	}
	if left := ends.Sub(e.clk.now()); left < 9*time.Hour {
		t.Errorf("given up %v before the end", left)
	}
	if !item.GetExpiresAt().AsTime().Equal(ends) {
		t.Errorf("a retry moved the end of the item: %v", item.GetExpiresAt().AsTime())
	}
	e.clk.advance(time.Hour)
	e.deliver()
	records := e.logoutRecords()
	if len(records) != 1 || !strings.Contains(string(mustJSON(records[0])), "exhausted") {
		t.Errorf("records %v", records)
	}
	if !strings.Contains(e.svc.Metrics(), "sluis_logout_dead_letter_total 1\n") || len(r.requests()) != 20 {
		t.Errorf("%s after %d requests", e.svc.Metrics(), len(r.requests()))
	}
}

// A redirect is an answer like any other that is no 2xx: it is not followed.
func TestARedirectOfTheClientIsNotFollowed(t *testing.T) {
	elsewhere := newReceiver(t)
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		r := newReceiver(t)
		r.answer = func(_ int, w http.ResponseWriter, req *http.Request) {
			http.Redirect(w, req, elsewhere.uri(), code)
		}
		e := backchannelEnv(t, r.uri())
		sid := e.signedOut()
		e.deliver()
		if item := e.notice(sid); len(r.requests()) != 1 || item.GetState() != "pending" || item.GetAttempts() != 1 {
			t.Errorf("%d: %d requests, item %v", code, len(r.requests()), item)
		}
	}
	if n := len(elsewhere.requests()); n != 0 {
		t.Errorf("a redirect was followed %d times", n)
	}
}

// The reuse of a code or of a refresh token ends a session that the client still holds, and tells it.
//
// verifies: REQ-SESS-009
func TestTheReuseOfACodeOrARefreshTokenTellsTheClient(t *testing.T) {
	t.Run("code", func(t *testing.T) {
		r := newReceiver(t)
		e := backchannelEnv(t, r.uri())
		code, p := e.signIn()
		id, _ := e.redeem(code, p)
		assertOAuth(t, e.token(codeRequest(code, p)), http.StatusBadRequest, "invalid_grant")
		if got := e.notices(); !slices.Equal(got, []string{id["sid"].(string)}) {
			t.Fatalf("deliveries %v, want %v", got, id["sid"])
		}
		e.deliver()
		if len(r.requests()) != 1 {
			t.Fatalf("%d requests", len(r.requests()))
		}
	})
	t.Run("refresh token", func(t *testing.T) {
		r := newReceiver(t)
		e := backchannelEnv(t, r.uri())
		_, first := e.signedInWithToken("alice")
		sid, _, _ := strings.Cut(first, ".")
		if _, ok := e.refreshes(first); !ok {
			t.Fatal("no rotation")
		}
		e.clk.advance(time.Hour)
		if _, ok := e.refreshes(first); ok {
			t.Fatal("a reused token is taken")
		}
		if got := e.notices(); !slices.Equal(got, []string{sid}) {
			t.Fatalf("deliveries %v", got)
		}
		e.deliver()
		if len(r.requests()) != 1 {
			t.Fatalf("%d requests", len(r.requests()))
		}
	})
}

// The client that revokes its token knows; a session that runs out ends at the client by the same limit; and a refresh that policy
// refuses while the sign-in is there ends nothing. None of the three is told. After the end of the sign-in the client is told at a
// refused refresh: TestAnApplicationThatASignOutMissedIsToldAtItsFirstRenewal.
func TestNothingElseThatEndsAChainTellsTheClient(t *testing.T) {
	for name, end := range map[string]func(*env, string){
		"the client's own revoke": func(e *env, rt string) {
			e.revoke(&sessionv2alpha1.RevokeRequest{Token: rt, ClientId: testClient})
		},
		"expiry": func(e *env, rt string) {
			e.clk.advance(13 * time.Hour)
			e.refreshes(rt)
		},
		"a refresh that policy refuses": func(e *env, rt string) {
			e.policy.decide = func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-no", Digest: "digest-1"}, nil
			}
			e.refreshes(rt)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newReceiver(t)
			e := backchannelEnv(t, r.uri())
			_, rt := e.signedInWithToken("alice")
			end(e, rt)
			if _, ok := e.refreshes(rt); ok {
				t.Fatal("the chain lives")
			}
			e.deliver()
			if len(e.notices()) != 0 || len(r.requests()) != 0 {
				t.Errorf("%v deliveries, %d requests", e.notices(), len(r.requests()))
			}
		})
	}
}

// A chain that was written while the sign-out ran is ended by it, and its client is told as well.
func TestALateChainOfASignOutTellsItsClient(t *testing.T) {
	r := newReceiver(t)
	e := backchannelEnv(t, r.uri())
	p, rt := e.signedInWithToken("alice")
	sid, _, _ := strings.Cut(rt, ".")
	k := key("session-chain", testTenant, sid)
	e.store.mu.Lock()
	late := e.store.items[k]
	delete(e.store.items, k)
	e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
		if ops[0].GetAddress().GetKind() == "browser-session" && ops[0].GetVerb() == storev2alpha1.Verb_DELETE {
			s.items[k] = late
		}
	}
	e.store.mu.Unlock()
	p.signOutPage()
	e.wantPage(p.signOut(), http.StatusOK, "signed-out")
	if got := e.notices(); !slices.Equal(got, []string{sid}) {
		t.Fatalf("deliveries %v", got)
	}
}

// The end of a chain and the item that is owed for it are one write.
func TestTheDeliveryIsWrittenWithTheDeleteOfTheChain(t *testing.T) {
	e := backchannelEnv(t, "https://app.example.com/logout")
	sid := e.signedOut()
	n := 0
	for _, ops := range e.store.writes {
		for _, op := range ops {
			if op.GetAddress().GetKind() != logoutKindName || op.GetVerb() != storev2alpha1.Verb_CREATE {
				continue
			}
			n++
			if len(ops) != 2 || ops[0].GetVerb() != storev2alpha1.Verb_DELETE || ops[0].GetAddress().GetId() != sid {
				t.Errorf("the batch is %v", ops)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d creates", n)
	}
}

// Two replicas and one store: every item is sent once. A claim that another replica has taken first is left to it.
func TestTwoReplicasSendAnItemOnce(t *testing.T) {
	t.Run("at the same time", func(t *testing.T) {
		r := newReceiver(t)
		e := backchannelEnv(t, r.uri())
		const n = 12
		p, _ := e.signedInWithToken("alice")
		for range n - 1 {
			e.redeem(e.again(p))
		}
		p.signOutPage()
		e.wantPage(p.signOut(), http.StatusOK, "signed-out")
		if len(e.notices()) != n {
			t.Fatalf("%d deliveries", len(e.notices()))
		}
		second, err := sessiond.New(e.opts)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for _, s := range []*sessiond.Service{e.svc, second} {
			wg.Go(func() {
				for range n {
					s.DeliverLogouts(context.Background())
				}
			})
		}
		wg.Wait()
		sids := map[any]int{}
		for _, g := range r.requests() {
			sids[e.logoutClaimsOf(g)["sid"]]++
		}
		if len(sids) != n || len(r.requests()) != n || len(e.owed()) != 0 {
			t.Errorf("%d requests for %d sids, %d left", len(r.requests()), len(sids), len(e.owed()))
		}
	})
	t.Run("the claim is lost", func(t *testing.T) {
		r := newReceiver(t)
		e := backchannelEnv(t, r.uri())
		sid := e.signedOut()
		e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
			if ops[0].GetAddress().GetKind() == logoutKindName && ops[0].GetVerb() == storev2alpha1.Verb_UPDATE {
				s.items[key(logoutKindName, "", sid)].version++
				s.beforeWrite = nil
			}
		}
		e.deliver()
		if len(r.requests()) != 0 {
			t.Fatal("sent without the claim")
		}
	})
}

// A replica that stops between its claim and the answer leaves the item claimed: nobody sends it until the claim has run
// out, and then one does.
func TestAnAttemptOfAReplicaThatDiedIsMadeAgain(t *testing.T) {
	r := newReceiver(t)
	arrived := make(chan struct{}, 1)
	held := hang(t)
	r.answer = func(n int, w http.ResponseWriter, req *http.Request) {
		if n == 1 {
			arrived <- struct{}{}
			held(n, w, req)
		}
	}
	e := backchannelEnv(t, r.uri())
	sid := e.signedOut()
	ctx, die := context.WithCancel(context.Background())
	e.svc.DispatchLogouts(ctx)
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was sent")
	}
	die()
	e.svc.LogoutsSent()
	if item := e.notice(sid); item.GetState() != "pending" || item.GetAttempts() != 1 {
		t.Fatalf("item %v", item)
	}
	second, err := sessiond.New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	e.clk.advance(59 * time.Second)
	second.DeliverLogouts(context.Background())
	if len(r.requests()) != 1 {
		t.Fatal("sent inside the claim")
	}
	e.clk.advance(2 * time.Second)
	second.DeliverLogouts(context.Background())
	if len(r.requests()) != 2 || len(e.owed()) != 0 {
		t.Errorf("%d requests, %v left", len(r.requests()), e.owed())
	}
}

// An attempt has a time limit: a receiver that hangs costs one attempt and is retried.
func TestAReceiverThatHangsEndsTheAttempt(t *testing.T) {
	r := newReceiver(t)
	r.answer = hang(t)
	e := backchannelEnv(t, r.uri())
	sid := e.signedOut()
	opts := e.opts
	opts.LogoutTimeout = 200 * time.Millisecond
	svc, err := sessiond.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	svc.DeliverLogouts(context.Background())
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("the attempt took %v", took)
	}
	if item := e.notice(sid); item.GetState() != "pending" || item.GetAttempts() != 1 || len(r.requests()) != 1 {
		t.Errorf("item %v, %d requests", item, len(r.requests()))
	}
}

// A client that is slow holds four places and no more: another client is told while its receiver hangs.
func TestASlowReceiverDoesNotHoldTheOthers(t *testing.T) {
	slow, fast := newReceiver(t), newReceiver(t)
	slow.answer = hang(t)
	arrived := make(chan struct{}, 1)
	fast.answer = func(int, http.ResponseWriter, *http.Request) { arrived <- struct{}{} }
	e := backchannelEnv(t, slow.uri(), func(o *options) { o.extra[0].BackchannelLogoutUri = fast.uri() })
	p, _ := e.signedInWithToken("alice")
	for range 9 {
		e.redeem(e.again(p))
	}
	e.redeem(e.againAt(p, silentApp))
	p.signOutPage()
	e.wantPage(p.signOut(), http.StatusOK, "signed-out")
	ctx, stop := context.WithCancel(context.Background())
	defer func() { stop(); e.svc.LogoutsSent() }()
	e.svc.DispatchLogouts(ctx)
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the other client waits for the slow one")
	}
	// Four arrive in their own time on a busy machine, and a fifth would come right after them.
	for end := time.Now().Add(5 * time.Second); len(slow.requests()) < 4 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(slow.requests()); n != 4 {
		t.Errorf("%d attempts at one time to one client", n)
	}
}

// A sign-out of a hundred sessions answers while the receiver hangs; the loop, running beside it, sends the first attempt
// at once and not at its next tick.
//
// verifies: REQ-SESS-010
func TestASignOutWaitsForNoReceiver(t *testing.T) {
	r := newReceiver(t)
	arrived := make(chan struct{}, 200)
	held := hang(t)
	r.answer = func(n int, w http.ResponseWriter, req *http.Request) {
		arrived <- struct{}{}
		held(n, w, req)
	}
	e := backchannelEnv(t, r.uri())
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.svc.RunLogouts(ctx) }()
	defer func() { stop(); <-done }()

	p, _ := e.signedInWithToken("alice")
	for range 99 {
		e.redeem(e.again(p))
	}
	p.signOutPage()
	time.Sleep(50 * time.Millisecond) // the first round of the loop has found nothing
	began := time.Now()
	e.wantPage(p.signOut(), http.StatusOK, "signed-out")
	if took := time.Since(began); took >= 5*time.Second {
		t.Errorf("the sign-out took %v", took) // one attempt may hang for 10 seconds
	}
	select {
	case <-arrived:
	case <-time.After(3 * time.Second):
		t.Error("the first attempt waited for a tick")
	}
	if n := len(e.notices()); n != 100 {
		t.Errorf("%d deliveries", n)
	}
}

// The declaration is read again before each attempt: a client that is gone, or has no address any more, is not called. Its item
// says so until it expires, and it is no alarm.
//
// verifies: REQ-SESS-065, REQ-SESS-066
func TestTheDeclarationIsReadBeforeEveryAttempt(t *testing.T) {
	for name, change := range map[string]func(*env){
		"the client is gone": func(e *env) { e.store.remove("installation-client", "", testClient) },
		"the address is gone": func(e *env) {
			e.store.put("installation-client", "", testClient, clientOf(testClient))
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newReceiver(t)
			e := backchannelEnv(t, r.uri())
			sid := e.signedOut()
			ends := e.notice(sid).GetExpiresAt().AsTime()
			change(e)
			e.clk.advance(time.Minute)
			e.deliver()
			item := e.notice(sid)
			if len(r.requests()) != 0 || item.GetState() != "untold" || !item.GetDecidedAt().AsTime().Equal(e.clk.now()) ||
				!item.GetExpiresAt().AsTime().Equal(ends) {
				t.Errorf("%d requests, item %v", len(r.requests()), item)
			}
			if len(e.logoutRecords()) != 0 || !strings.Contains(e.svc.Metrics(), "sluis_logout_dead_letter_total 0\n") {
				t.Errorf("records %v, metrics %s", e.logoutRecords(), e.svc.Metrics())
			}
		})
	}
	t.Run("the declaration cannot be read", func(t *testing.T) {
		r := newReceiver(t)
		e := backchannelEnv(t, r.uri())
		sid := e.signedOut()
		e.store.putRaw("installation-client", "", testClient, []byte{0xff})
		e.deliver()
		if item := e.notice(sid); item.GetAttempts() != 0 || len(r.requests()) != 0 {
			t.Errorf("item %v, %d requests", item, len(r.requests()))
		}
	})
}

// The address is checked again when it is used: outside development a loopback address is not connected to, neither as a
// literal in http nor behind a name in https.
func TestALoopbackAddressIsNotCalledOutsideDevelopment(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	for _, tc := range []struct {
		environment, uri string
		connects         bool
	}{
		{"production", "http://127.0.0.1:" + port + "/logout", false},
		{"production", "https://localhost:" + port + "/logout", false},
		{"production", "https://127.0.0.1:" + port + "/logout", false},
		{"development", "https://127.0.0.1:" + port + "/logout", true},
	} {
		e := backchannelEnv(t, tc.uri)
		sid := e.signedOut()
		e.store.put("boundary", "", "default", &configv2alpha1.Boundary{
			Name: testBoundary, Environment: tc.environment, Issuer: testIssuer, DefaultTenant: testTenant,
		})
		before := accepted.Load()
		e.deliver()
		time.Sleep(50 * time.Millisecond)
		if got := accepted.Load() > before; got != tc.connects {
			t.Errorf("%s %s: connected %v", tc.environment, tc.uri, got)
		}
		if item := e.notice(sid); item.GetState() != "pending" || item.GetAttempts() != 1 {
			t.Errorf("%s %s: %v", tc.environment, tc.uri, item)
		}
	}
}

// The counters are on a socket of mode 0600.
func TestTheDeadLetterCounterIsServedOnASocket(t *testing.T) {
	e := newEnv(t, nil)
	path := shortDir(t) + "/m.sock"
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.svc.ServeMetrics(ctx, path) }()
	var fi os.FileInfo
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		var err error
		if fi, err = os.Stat(path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no socket")
		}
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	res, err := client.Get("http://session/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(b), "# TYPE sluis_logout_dead_letter_total counter\n") {
		t.Errorf("%d %s", res.StatusCode, b)
	}
	client.CloseIdleConnections()
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// While sluis cannot sign (its signer is down, or its node waits to be unlocked) the client is not asked, so no attempt of
// it is used up, however long that lasts; the client is told when the signer is back. An outage as long as the item lives
// is given up in its last hour, so it is counted too.
//
// verifies: REQ-SESS-010, REQ-SESS-021
func TestAnOutageOfTheSignerUsesUpNoAttempt(t *testing.T) {
	down := func(e *env, err error) {
		e.signer.mu.Lock()
		e.signer.err = err
		e.signer.mu.Unlock()
	}
	unavailable := connect.NewError(connect.CodeUnavailable, errors.New("locked"))

	r := newReceiver(t)
	e := backchannelEnv(t, r.uri())
	sid := e.signedOut()
	down(e, unavailable)
	for range 60 {
		e.deliver()
		if item := e.notice(sid); item.GetState() != "pending" || item.GetAttempts() != 0 || !item.GetNextAttempt().AsTime().After(e.clk.now()) {
			t.Fatalf("while the signer is down: %v", item)
		}
		e.clk.advance(20 * time.Minute)
	}
	down(e, nil)
	e.deliver()
	if item := e.notice(sid); len(r.requests()) != 1 || item.GetState() != "done" || item.GetAttempts() != 1 {
		t.Fatalf("after the outage: %d requests, item %v", len(r.requests()), item)
	}

	r = newReceiver(t)
	e = backchannelEnv(t, r.uri())
	sid = e.signedOut()
	down(e, unavailable)
	e.clk.advance(23*time.Hour + time.Minute)
	e.deliver()
	if item := e.notice(sid); item.GetState() != "dead" || len(r.requests()) != 0 {
		t.Fatalf("in the last hour: %v after %d requests", item, len(r.requests()))
	}
	if !strings.Contains(e.svc.Metrics(), "sluis_logout_dead_letter_total 1\n") {
		t.Error(e.svc.Metrics())
	}
}
