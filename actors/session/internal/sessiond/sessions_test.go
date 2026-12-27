//go:build sluis_test

package sessiond_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"maps"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

var (
	entriesRe = regexp.MustCompile(`name="entries" value="([^"]+)"`)
	buttonRe  = regexp.MustCompile(`<button type="submit" name="end" value="([^"]+)"`)
)

// sessionsTab is a browser at the page of its sign-ins: the page browser and the sealed list of the page it was shown.
type sessionsTab struct {
	*pageBrowser
	list string
}

func (e *env) tab(p *pageBrowser) *sessionsTab { return &sessionsTab{pageBrowser: p} }

func (p *sessionsTab) keep(r *typev2alpha1.HttpReply) *typev2alpha1.HttpReply {
	p.took(r)
	if m := entriesRe.FindSubmatch(r.GetBody()); m != nil {
		p.list = html.UnescapeString(string(m[1]))
	}
	return r
}

// open is GET /sessions.
func (p *sessionsTab) open() *typev2alpha1.HttpReply {
	p.e.t.Helper()
	res, err := p.e.client.SessionsPage(context.Background(), connect.NewRequest(&sessionv2alpha1.SessionsPageRequest{SessionCookie: p.session}))
	if err != nil {
		p.e.t.Fatalf("SessionsPage: %v", err)
	}
	return p.keep(res.Msg)
}

// press is POST /sessions with what the browser holds.
func (p *sessionsTab) press(end string) *typev2alpha1.HttpReply {
	p.e.t.Helper()
	res, err := p.e.client.SessionsEnd(context.Background(), connect.NewRequest(&sessionv2alpha1.SessionsEndRequest{
		Csrf: p.csrf, FormCookie: p.form, SessionCookie: p.session, Entries: p.list, End: end,
	}))
	if err != nil {
		p.e.t.Fatalf("SessionsEnd: %v", err)
	}
	return p.keep(res.Msg)
}

// another is one more browser of the person, with a chain of the test client. A clock step keeps the order of the list.
func (e *env) another(who string) (*sessionsTab, string) {
	e.t.Helper()
	p, rt := e.signedInWithToken(who)
	e.clk.advance(time.Second)
	return e.tab(p), rt
}

// buttonFor is the button that ends the session of the browser, by the list that the page sealed.
func (p *sessionsTab) buttonFor(other *sessionsTab) string {
	p.e.t.Helper()
	id, enc, _ := strings.Cut(p.list, ".")
	env, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		p.e.t.Fatal(err)
	}
	pt, err := p.e.key.openForTest("cookie", &typev2alpha1.Address{Kind: "session-list", Id: id}, env)
	if err != nil {
		p.e.t.Fatal(err)
	}
	for i, target := range protoOf(p.e.t, pt, &sessionv2alpha1.SessionList{}).GetTargets() {
		if target == other.id() {
			return strconv.Itoa(i)
		}
	}
	p.e.t.Fatal("the session is not in the list")
	return ""
}

func (e *env) has(id string) bool {
	_, _, ok := e.store.raw("browser-session", testTenant, id)
	return ok
}

// signoutRecords are the records of session.signout, as text.
func (e *env) signoutRecords() []string {
	var out []string
	for _, r := range e.records() {
		md, _ := r["metadata"].(map[string]any)
		if md["event_code"] == sessiond.ActionSignout {
			b, err := json.Marshal(r)
			if err != nil {
				e.t.Fatal(err)
			}
			out = append(out, string(b))
		}
	}
	return out
}

// The page lists the sign-ins of the person, this browser first, with the applications under each, and names no id of a
// session and no sid. Looking writes nothing and is not audited.
//
// verifies: REQ-SESS-006
func TestTheSessionsPageListsThePersonsSignIns(t *testing.T) {
	const odd = `<script>alert("x")</script>`
	e := newEnv(t, nil)
	first, rtFirst := e.another("alice")
	e.clk.advance(time.Hour)
	second, rtSecond := e.another("alice")
	_, rtBob := e.another("bob")

	sid, _, _ := strings.Cut(rtFirst, ".")
	e.store.change("session-chain", testTenant, sid, func(b []byte) []byte {
		c := protoOf(t, b, &sessionv2alpha1.SessionChain{})
		c.ClientId = odd
		b, err := proto.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return b
	})

	writes, records := len(e.store.writes), len(e.records())
	r := second.open()
	e.wantPage(r, http.StatusOK, "sessions")
	page := string(r.GetBody())
	if len(e.store.writes) != writes || len(e.records()) != records {
		t.Error("looking wrote or was audited")
	}
	if n := strings.Count(page, `data-sluis-session="`); n != 2 {
		t.Fatalf("%d entries\n%s", n, page)
	}
	if strings.Index(page, `data-sluis-session="this"`) > strings.Index(page, `data-sluis-session="other"`) {
		t.Error("this browser is not first")
	}
	other := page[strings.Index(page, `data-sluis-session="other"`):]
	for _, want := range []string{
		`<time datetime="2026-11-04T09:00:00Z">2026-11-04 09:00:00 UTC</time>`, "with your identity provider",
		html.EscapeString(odd) + ", last renewed", "End the sign-in that began 2026-11-04 09:00:00 UTC",
		`aria-describedby="session-1 facts-1"`,
	} {
		if !strings.Contains(other, want) {
			t.Errorf("the other browser lacks %q\n%s", want, other)
		}
	}
	if strings.Contains(page, "<script>") {
		t.Error("a client's name is not escaped")
	}
	if got := buttonRe.FindAllStringSubmatch(page, -1); len(got) != 3 || got[2][1] != "everywhere" {
		t.Errorf("buttons %v", got)
	}
	for _, id := range []string{first.id(), second.id(), sid} {
		if strings.Contains(page, id) {
			t.Error("an id stands in the page")
		}
	}
	secondSid, _, _ := strings.Cut(rtSecond, ".")
	bobSid, _, _ := strings.Cut(rtBob, ".")
	if strings.Contains(page, secondSid) || strings.Contains(page, bobSid) {
		t.Error("a sid stands in the page")
	}
}

func TestTheSessionsPageSaysNothingToNobody(t *testing.T) {
	e := newEnv(t, nil)
	e.another("alice")
	ended, _ := e.another("alice")
	e.store.change("browser-session", testTenant, ended.id(), nil)
	for name, p := range map[string]*sessionsTab{
		"no cookie": e.tab(&pageBrowser{browser: &browser{e: e}}),
		"ended":     ended,
	} {
		r := p.open()
		e.wantPage(r, http.StatusOK, "sessions-none")
		page := string(r.GetBody())
		if strings.Contains(page, "<form") || strings.Contains(page, "<li") || p.form != "" {
			t.Errorf("%s: %s", name, page)
		}
	}
}

// One browser ends another: the other's refresh token is refused, this one's is not, and one record says so.
//
// verifies: REQ-SESS-006
func TestAPersonEndsAnotherSignIn(t *testing.T) {
	e := newEnv(t, nil)
	mine, rtMine := e.another("alice")
	other, rtOther := e.another("alice")
	third, rtThird := e.another("alice")
	id := other.id()
	mine.open()
	before := len(e.signoutRecords())
	r := mine.press(mine.buttonFor(other))
	e.wantPage(r, http.StatusOK, "sessions")
	if !strings.Contains(string(r.GetBody()), `data-sluis-note="ended"`) || strings.Count(string(r.GetBody()), `data-sluis-session="`) != 2 {
		t.Errorf("%s", r.GetBody())
	}
	if e.has(id) || !e.has(mine.id()) || !e.has(third.id()) {
		t.Error("the wrong session ended")
	}
	if _, ok := e.refreshes(rtOther); ok {
		t.Error("the ended sign-in's refresh token is taken")
	}
	for _, rt := range []string{rtMine, rtThird} {
		if _, ok := e.refreshes(rt); !ok {
			t.Error("another sign-in ended")
		}
	}
	if got := e.signoutRecords(); len(got) != before+1 || !strings.Contains(got[len(got)-1], `"chains_ended":1`) || strings.Contains(got[len(got)-1], "sessions_ended") {
		t.Errorf("records %v", got)
	}
}

// Ending this browser's own entry is the sign-out of /signout.
func TestEndingThisBrowserIsSignOut(t *testing.T) {
	e := newEnv(t, nil)
	mine, rt := e.another("alice")
	other, rtOther := e.another("alice")
	id := mine.id()
	mine.open()
	e.wantPage(mine.press("0"), http.StatusOK, "signed-out")
	if e.has(id) || mine.session != "" || !e.has(other.id()) {
		t.Error("not signed out as at /signout")
	}
	if _, ok := e.refreshes(rt); ok {
		t.Error("the refresh token is taken")
	}
	if _, ok := e.refreshes(rtOther); !ok {
		t.Error("the other sign-in ended")
	}
}

// Everywhere ends every sign-in of the person, this browser's too, and nothing of anybody else: not another person's, not an
// agent session, not an item of another tenant or another subject that stands under the person's index value.
//
// verifies: REQ-SESS-011
func TestSignOutEverywhere(t *testing.T) {
	e := newEnv(t, nil)
	mine, rtMine := e.another("alice")
	other, rtOther := e.another("alice")
	bob, rtBob := e.another("bob")
	code, params := e.again(other.pageBrowser)
	_, all := e.redeem(code, params)
	agent := all["refresh_token"].(string)
	agentSid, _, _ := strings.Cut(agent, ".")
	e.setClass(agentSid, "agent")

	// Bob's session under alice's index value, and a copy of alice's in another tenant.
	bobID, mineID, otherID := bob.id(), mine.id(), other.id()
	e.store.mu.Lock()
	of := func(tenant, id string) string { return key("browser-session", tenant, id) }
	aliceIndex := maps.Clone(e.store.items[of(testTenant, mineID)].indexes)
	e.store.items[of(testTenant, bobID)].indexes = aliceIndex
	elsewhere := *e.store.items[of(testTenant, mineID)]
	e.store.items[of("globex", mineID)] = &elsewhere
	e.store.mu.Unlock()

	r := mine.open()
	if n := strings.Count(string(r.GetBody()), `data-sluis-session="`); n != 2 {
		t.Fatalf("%d entries: another's session is listed", n)
	}
	res := mine.press("everywhere")
	e.wantPage(res, http.StatusOK, "signed-out-everywhere")
	if !strings.Contains(string(res.GetBody()), `data-sluis-ended="2"`) || mine.session != "" || mine.form != "" {
		t.Errorf("%s", res.GetBody())
	}
	if e.has(mineID) || e.has(otherID) || !e.has(bobID) {
		t.Error("wrong sessions ended")
	}
	if _, _, ok := e.store.raw("browser-session", "globex", mineID); !ok {
		t.Error("another tenant's item was deleted")
	}
	if _, _, ok := e.store.raw("session-chain", testTenant, agentSid); !ok {
		t.Error("the agent chain ended")
	}
	for _, rt := range []string{rtMine, rtOther} {
		if _, ok := e.refreshes(rt); ok {
			t.Error("a refresh token is taken after everywhere")
		}
	}
	if _, ok := e.refreshes(rtBob); !ok {
		t.Error("bob was signed out")
	}
	got := e.signoutRecords()
	if len(got) != 1 || !strings.Contains(got[0], `"sessions_ended":2`) || !strings.Contains(got[0], `"chains_ended":2`) {
		t.Errorf("records %v", got)
	}
}

// A post is believed only with the form of this browser session, its token, and the list that was sealed with them: not with
// another person's list, one of another browser of the same person, one of an earlier page, an old one, or an altered one.
func TestTheSessionsFormIsBoundToItsPage(t *testing.T) {
	type tabs struct {
		e                *env
		mine, other, bob *sessionsTab
	}
	for name, change := range map[string]func(tabs) string{
		"another person's list":          func(x tabs) string { x.mine.list = x.bob.list; return "0" },
		"a list of another browser":      func(x tabs) string { x.mine.list = x.other.list; return "0" },
		"everywhere with another's list": func(x tabs) string { x.mine.list = x.bob.list; return "everywhere" },
		"another browser's whole form": func(x tabs) string {
			x.mine.form, x.mine.csrf, x.mine.list = x.other.form, x.other.csrf, x.other.list
			return "everywhere"
		},
		"the list of an earlier page": func(x tabs) string {
			old := x.mine.list
			x.mine.open()
			x.mine.list = old
			return "1"
		},
		"an old form":     func(x tabs) string { x.e.clk.advance(5 * time.Minute); return "1" },
		"no list":         func(x tabs) string { x.mine.list = ""; return "1" },
		"an altered list": func(x tabs) string { x.mine.list = x.mine.list[:len(x.mine.list)-2] + "AA"; return "1" },
		"no form cookie":  func(x tabs) string { x.mine.form = ""; return "everywhere" },
		"another token":   func(x tabs) string { x.mine.csrf += "x"; return "everywhere" },
		"no button":       func(tabs) string { return "" },
		"no such entry":   func(tabs) string { return "3" },
		"a negative one":  func(tabs) string { return "-1" },
		"another form":    func(tabs) string { return "01" },
		"the sign-out page's form": func(x tabs) string {
			x.mine.signOutPage()
			return "everywhere"
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			mine, _ := e.another("alice")
			other, _ := e.another("alice")
			bob, _ := e.another("bob")
			bob.open()
			other.open()
			mine.open()
			end := change(tabs{e, mine, other, bob})
			before := e.store.count("browser-session", testTenant)
			e.wantPage(mine.press(end), http.StatusForbidden, "sessions-restart")
			if n := e.store.count("browser-session", testTenant); n != before || e.store.count("session-chain", testTenant) != 3 {
				t.Errorf("something ended: %d sessions", n)
			}
		})
	}
}

// An entry that is gone when its button is pressed: what applications started from it ends; with nothing left the page says
// that it had ended.
func TestEndingASignInThatIsGone(t *testing.T) {
	e := newEnv(t, nil)
	mine, _ := e.another("alice")
	other, rt := e.another("alice")
	mine.open()
	button := mine.buttonFor(other)
	sid, _, _ := strings.Cut(rt, ".")
	e.store.change("browser-session", testTenant, other.id(), nil)
	r := mine.press(button)
	e.wantPage(r, http.StatusOK, "sessions")
	if _, _, ok := e.store.raw("session-chain", testTenant, sid); ok || !strings.Contains(string(r.GetBody()), `data-sluis-note="ended"`) {
		t.Errorf("the chain of the gone session: %s", r.GetBody())
	}

	third, rt3 := e.another("alice")
	mine.open()
	button = mine.buttonFor(third)
	sid, _, _ = strings.Cut(rt3, ".")
	e.store.change("browser-session", testTenant, third.id(), nil)
	e.store.change("session-chain", testTenant, sid, nil)
	before := len(e.signoutRecords())
	r = mine.press(button)
	e.wantPage(r, http.StatusOK, "sessions")
	if !strings.Contains(string(r.GetBody()), `data-sluis-note="gone"`) || len(e.signoutRecords()) != before {
		t.Errorf("%s", r.GetBody())
	}
}

// An item that does not open neither breaks the page nor stops "everywhere". It is left, because nothing in it says whose it
// is, and what applications started from it ends.
func TestADamagedSignInDoesNotStopAnything(t *testing.T) {
	e := newEnv(t, nil)
	mine, _ := e.another("alice")
	damaged, rt := e.another("alice")
	other, _ := e.another("alice")
	id := damaged.id()
	e.store.change("browser-session", testTenant, id, func([]byte) []byte { return []byte("not an envelope") })

	r := mine.open()
	e.wantPage(r, http.StatusOK, "sessions")
	if page := string(r.GetBody()); strings.Count(page, `data-sluis-session="`) != 2 || !strings.Contains(page, `data-sluis-unreadable`) {
		t.Fatalf("%s", page)
	}
	otherID := other.id()
	e.wantPage(mine.press("everywhere"), http.StatusOK, "signed-out-everywhere")
	if e.has(otherID) || !e.has(id) {
		t.Error("the readable one is left, or the damaged one deleted")
	}
	if _, ok := e.refreshes(rt); ok {
		t.Error("a chain under the damaged session is left")
	}
}

// More sign-ins than the page lists and than the index gives in one page: the page says so, and everywhere ends them all.
func TestEverywhereEndsMoreThanAreListed(t *testing.T) {
	e := newEnv(t, nil)
	mine, _ := e.another("alice")
	const n = 200
	for range n - 1 {
		p := &pageBrowser{browser: &browser{e: e}}
		p.signIn()
	}
	r := mine.open()
	e.wantPage(r, http.StatusOK, "sessions")
	page := string(r.GetBody())
	if strings.Count(page, `data-sluis-session="`) != 50 || !strings.Contains(page, `data-sluis-more="true"`) {
		t.Fatalf("%d entries listed", strings.Count(page, `data-sluis-session="`))
	}
	if len(mine.list) > 8*1024 {
		t.Errorf("the sealed list has %d bytes, more than one value at entry", len(mine.list))
	}
	res := mine.press("everywhere")
	e.wantPage(res, http.StatusOK, "signed-out-everywhere")
	if got := e.store.count("browser-session", testTenant); got != 0 {
		t.Errorf("%d sessions are left", got)
	}
	if !strings.Contains(string(res.GetBody()), fmt.Sprintf(`data-sluis-ended="%d"`, n)) {
		t.Errorf("%s", res.GetBody())
	}
}

// deletes counts the deletes of browser sessions in a write, for a hook of the fake store.
func deletesSession(ops []*storev2alpha1.Operation) bool {
	return len(ops) == 1 && ops[0].GetVerb() == storev2alpha1.Verb_DELETE && ops[0].GetAddress().GetKind() == "browser-session"
}

// A store failure in the middle leaves this browser signed in, the page says that not all ended, and the same button ends
// the rest.
func TestEverywhereFailsHalfWayAndCanBePressedAgain(t *testing.T) {
	e := newEnv(t, nil)
	mine, _ := e.another("alice")
	e.another("alice")
	e.another("alice")
	mine.open()
	n := 0
	e.store.beforeWrite = func(f *fakeStore, ops []*storev2alpha1.Operation) {
		if deletesSession(ops) {
			if n++; n == 1 {
				// The first delete goes through; every write after it fails.
				f.failWrites = connect.NewError(connect.CodeUnavailable, errors.New("down"))
			}
		}
	}
	r := mine.press("everywhere")
	e.wantPage(r, http.StatusServiceUnavailable, "sessions")
	if !strings.Contains(string(r.GetBody()), `data-sluis-note="not-all"`) {
		t.Fatalf("%s", r.GetBody())
	}
	if got := e.store.count("browser-session", testTenant); got != 2 || !e.has(mine.id()) {
		t.Fatalf("%d sessions, this browser's %v", got, e.has(mine.id()))
	}
	got := e.signoutRecords()
	if len(got) == 0 || !strings.Contains(got[len(got)-1], "incomplete") {
		t.Errorf("records %v", got)
	}
	e.store.mu.Lock()
	e.store.beforeWrite, e.store.failWrites = nil, nil
	e.store.mu.Unlock()
	e.wantPage(mine.press("everywhere"), http.StatusOK, "signed-out-everywhere")
	if got := e.store.count("browser-session", testTenant); got != 0 {
		t.Errorf("%d sessions are left", got)
	}
}

// A listing that fails after the form was accepted gives a page that says so and links back.
func TestEverywhereWithAStoreThatCannotBeListed(t *testing.T) {
	e := newEnv(t, nil)
	mine, _ := e.another("alice")
	other, _ := e.another("alice")
	mine.open()
	e.store.mu.Lock()
	e.store.failLists = connect.NewError(connect.CodeUnavailable, errors.New("down"))
	e.store.mu.Unlock()
	e.wantPage(mine.press("everywhere"), http.StatusServiceUnavailable, "sessions-failed")
	if !e.has(mine.id()) || !e.has(other.id()) || mine.session == "" {
		t.Error("something ended")
	}
}

// A sign-in that completes while everywhere runs is found by the next reading of the index and ends too.
func TestASignInDuringEverywhereEndsToo(t *testing.T) {
	e := newEnv(t, nil)
	mine, _ := e.another("alice")
	e.another("alice")
	late, rt := e.another("alice")
	id := late.id()
	sid, _, _ := strings.Cut(rt, ".")
	sessionKey, chainKey := key("browser-session", testTenant, id), key("session-chain", testTenant, sid)
	// The third sign-in is taken out of the store, and put back at the first delete: it was not there when the index was read.
	e.store.mu.Lock()
	heldSession, heldChain := e.store.items[sessionKey], e.store.items[chainKey]
	delete(e.store.items, sessionKey)
	delete(e.store.items, chainKey)
	e.store.mu.Unlock()
	mine.open()
	arrived := false
	e.store.beforeWrite = func(f *fakeStore, ops []*storev2alpha1.Operation) {
		if deletesSession(ops) && !arrived {
			arrived = true
			f.items[sessionKey], f.items[chainKey] = heldSession, heldChain
		}
	}
	res := mine.press("everywhere")
	e.wantPage(res, http.StatusOK, "signed-out-everywhere")
	if !arrived || e.has(id) || !strings.Contains(string(res.GetBody()), `data-sluis-ended="3"`) {
		t.Errorf("the late sign-in: %v %v %s", arrived, e.has(id), res.GetBody())
	}
	if _, ok := e.refreshes(rt); ok {
		t.Error("its refresh token is taken")
	}
}

// Without a grant nothing ends and no page says that it did.
func TestTheSessionsPageWithoutAGrant(t *testing.T) {
	deny := func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-no", Digest: "digest-1"}, nil
	}
	e := newEnv(t, nil)
	mine, _ := e.another("alice")
	other, rt := e.another("alice")
	mine.open()
	button := mine.buttonFor(other)
	e.policy.decide = deny
	r := mine.press(button)
	e.wantPage(r, http.StatusServiceUnavailable, "sessions")
	if !strings.Contains(string(r.GetBody()), `data-sluis-note="denied"`) || !e.has(other.id()) || mine.session == "" {
		t.Errorf("%s", r.GetBody())
	}
	e.wantPage(mine.press("everywhere"), http.StatusServiceUnavailable, "signout-failed")
	if !e.has(other.id()) || !e.has(e.store.ids("browser-session", testTenant)[0]) || mine.session != "" {
		t.Error("a session was deleted, or the cookie kept")
	}
	e.policy.decide = nil
	if _, ok := e.refreshes(rt); !ok {
		t.Error("a chain ended")
	}
}

// A device that was approved in a browser session that was then ended from another browser starts no chain.
func TestEndingASignInEndsADeviceApprovedInIt(t *testing.T) {
	for _, end := range []string{"one", "everywhere"} {
		t.Run(end, func(t *testing.T) {
			e := pageEnv(t)
			approver := e.signedIn()
			e.clk.advance(time.Second)
			mine := e.tab(e.signedIn())
			dc, uc := e.deviceCodes(testClient)
			e.wantPage(approver.get(), http.StatusOK, "device-code")
			e.wantPage(approver.lookup(uc), http.StatusOK, "device-confirm")
			e.wantPage(approver.decide("approve"), http.StatusOK, "device-approved")
			mine.open()
			if end == "one" {
				e.wantPage(mine.press(mine.buttonFor(e.tab(approver))), http.StatusOK, "sessions")
			} else {
				e.wantPage(mine.press("everywhere"), http.StatusOK, "signed-out-everywhere")
			}
			assertOAuth(t, e.poll(dc), http.StatusBadRequest, "invalid_grant")
			if n := e.store.count("session-chain", testTenant); n != 0 {
				t.Errorf("%d chains", n)
			}
		})
	}
}

// An application that registered a logout address is told of each sign-in that ends from the page.
//
// verifies: REQ-SESS-038
func TestEverywhereTellsApplications(t *testing.T) {
	e := backchannelEnv(t, "https://app.example.test/logout", func(o *options) {
		o.extra = []*configv2alpha1.InstallationClient{clientOf(silentApp)}
	})
	mine, _ := e.another("alice")
	e.another("alice")
	mine.open()
	e.wantPage(mine.press("everywhere"), http.StatusOK, "signed-out-everywhere")
	if n := len(e.notices()); n != 2 {
		t.Errorf("%d notices", n)
	}
}

func TestTheSignOutPageLinksToTheSessions(t *testing.T) {
	e := newEnv(t, nil)
	p, _ := e.another("alice")
	if r := p.signOutPage(); !strings.Contains(string(r.GetBody()), `href="/sessions"`) {
		t.Errorf("%s", r.GetBody())
	}
}
