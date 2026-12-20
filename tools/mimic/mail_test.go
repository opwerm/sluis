package mimic_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/opwerm/sluis/v2/tools/mimic"
	"github.com/opwerm/sluis/v2/tools/mimic/mimictest"
)

// fakeMailpit answers the three endpoints of Mailpit v1.34.0's API that mimic uses, with the JSON shapes of its OpenAPI
// document (server/ui/api/v1/swagger.json at the tag v1.34.0; definitions MessagesSummary, MessageSummary, Message
// and Address):
//
//   - GET /api/v1/search?query=addressed:<term>&start&limit: a substring match over To, From, Cc, Bcc and Reply-To,
//     as Mailpit's "addressed:" filter is a LIKE '%term%' over each address list (internal/storage/search.go);
//   - GET /api/v1/message/{ID};
//   - DELETE /api/v1/messages with {"IDs": [...]}, which deletes every message when the list is empty, as Mailpit
//     does, so a test can catch mimic sending one.
type fakeMailpit struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	msgs   []map[string]any // newest first, each a Message document
	purged bool             // an empty delete reached the fake
	reqs   []string
	// override, when set, answers every request instead.
	override http.HandlerFunc
}

func newFakeMailpit(t *testing.T) *fakeMailpit {
	f := &fakeMailpit{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// add stores a message, as Mailpit would after SMTP, and returns its database ID.
func (f *fakeMailpit) add(from string, to []string, cc []string, subject, text, htmlBody string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := fmt.Sprintf("mp%020d", len(f.msgs)+1)
	addrs := func(l []string) []map[string]any {
		out := []map[string]any{}
		for _, a := range l {
			out = append(out, map[string]any{"Name": "", "Address": a})
		}
		return out
	}
	// The fields and their order as Mailpit's Message definition gives them.
	m := map[string]any{
		"ID": id, "MessageID": id + "@mailpit", "From": map[string]any{"Name": "Example IdP", "Address": from},
		"To": addrs(to), "Cc": addrs(cc), "Bcc": []map[string]any{}, "ReplyTo": []map[string]any{}, "ReturnPath": from,
		"Subject": subject, "ListUnsubscribe": map[string]any{"Header": "", "Links": []string{}, "Errors": "", "HeaderPost": ""},
		"Date": "2026-11-30T10:00:00.123+01:00", "Tags": []string{}, "Username": "", "Text": text, "HTML": htmlBody,
		"Size": len(text) + len(htmlBody), "Inline": []any{}, "Attachments": []any{},
	}
	f.msgs = append([]map[string]any{m}, f.msgs...)
	return id
}

func (f *fakeMailpit) has(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.msgs, func(m map[string]any) bool { return m["ID"] == id })
}

func (f *fakeMailpit) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.msgs)
}

func summary(m map[string]any) map[string]any {
	s := map[string]any{"Read": false, "Created": "2026-11-30T09:00:00.5Z", "Attachments": 0, "Snippet": strings.TrimSpace(m["Text"].(string))}
	for _, k := range []string{"ID", "MessageID", "From", "To", "Cc", "Bcc", "ReplyTo", "Subject", "Username", "Tags", "Size"} {
		s[k] = m[k]
	}
	return s
}

func (f *fakeMailpit) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.reqs = append(f.reqs, r.Method+" "+r.URL.Path)
	override := f.override
	f.mu.Unlock()
	if override != nil {
		override(w, r)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/search":
		term, ok := strings.CutPrefix(r.URL.Query().Get("query"), "addressed:")
		if !ok {
			http.Error(w, "the fake knows addressed: only", http.StatusBadRequest)
			return
		}
		start, _ := strconv.Atoi(r.URL.Query().Get("start"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		var found []map[string]any
		for _, m := range f.msgs {
			b, _ := json.Marshal([]any{m["To"], m["From"], m["Cc"], m["Bcc"], m["ReplyTo"]})
			if strings.Contains(strings.ToLower(string(b)), strings.ToLower(term)) {
				found = append(found, summary(m))
			}
		}
		page := []map[string]any{}
		for i := start; i < len(found) && i < start+limit; i++ {
			page = append(page, found[i])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"total": len(f.msgs), "unread": len(f.msgs), "count": len(page), "messages_count": len(found),
			"messages_unread": len(found), "start": start, "tags": []string{}, "messages": page,
		})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/message/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/message/")
		for _, m := range f.msgs {
			if m["ID"] == id {
				_ = json.NewEncoder(w).Encode(m)
				return
			}
		}
		http.Error(w, "Not found", http.StatusNotFound)
	case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/messages":
		var body struct{ IDs []string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.IDs) == 0 {
			f.purged = true
			f.msgs = nil
		}
		f.msgs = slices.DeleteFunc(f.msgs, func(m map[string]any) bool { return slices.Contains(body.IDs, m["ID"].(string)) })
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	default:
		http.Error(w, "not an endpoint of the fake", http.StatusNotFound)
	}
}

// startMail starts mimic with its mailboxes on the fake Mailpit.
func startMail(t *testing.T) (*mimictest.Mimic, *fakeMailpit) {
	t.Helper()
	f := newFakeMailpit(t)
	m := mimictest.Start(t, func(c *mimic.Config) { c.Mail.MailpitURL = f.srv.URL })
	return m, f
}

// call sends a request with a browser and returns the status and the body.
func call(t *testing.T, b *http.Client, method, u string) (int, []byte, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(method, u, nil)
	res, err := b.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, body, res.Header
}

type apiList struct {
	Mailbox  string `json:"mailbox"`
	Messages []struct {
		ID      string `json:"id"`
		Subject string `json:"subject"`
		From    struct {
			Address string `json:"address"`
		} `json:"from"`
		Received string `json:"received"`
	} `json:"messages"`
}

type apiMessage struct {
	ID      string `json:"id"`
	Mailbox string `json:"mailbox"`
	Subject string `json:"subject"`
	Date    string `json:"date"`
	Text    string `json:"text"`
	HTML    string `json:"html"`
	To      []struct {
		Address string `json:"address"`
	} `json:"to"`
	Links     []string `json:"links"`
	Truncated bool     `json:"truncated"`
}

func list(t *testing.T, b *http.Client, issuer, identity string) apiList {
	t.Helper()
	status, body, _ := call(t, b, http.MethodGet, issuer+"/mailboxes/"+identity+"/messages")
	if status != http.StatusOK {
		t.Fatalf("list answered %d: %s", status, body)
	}
	var l apiList
	if err := json.Unmarshal(body, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

const verifyLink = "https://idp.devel.example.com/realms/example-a-test/login-actions/action-token?key=eyJhbGciOi.x.y&client_id=account&tab_id=Ab1"

// A CI job reads an identity's verify-email mail, follows its link, and clears the mailbox.
func TestACIJobReadsAVerifyEmailMail(t *testing.T) {
	m, f := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	html := `<p>Someone has created an account with this email address.</p><p><a href="` +
		strings.ReplaceAll(verifyLink, "&", "&amp;") + `" rel="nofollow">Link to e-mail address verification</a></p>`
	text := "Someone has created an account with this email address.\n\n" + verifyLink + "\n\nThis link will expire within 5 minutes.\n"
	id := f.add("no-reply@example-a.test", []string{"alice@example-a.test"}, nil, "Verify email", text, html)
	other := f.add("no-reply@example-a.test", []string{"bob.builder@example-a.test"}, nil, "For Bob", "hi bob", "")

	b := m.HandOff("ci-job-1", []string{actA})
	l := list(t, b, issuer, "alice")
	if l.Mailbox != "alice@example-a.test" || len(l.Messages) != 1 || l.Messages[0].ID != id || l.Messages[0].Subject != "Verify email" ||
		l.Messages[0].From.Address != "no-reply@example-a.test" || l.Messages[0].Received != "2026-11-30T09:00:00Z" {
		t.Fatalf("alice's mailbox is %+v", l)
	}
	// Bob's mailbox holds his mail under his e-mail local part, bob.builder, not his username.
	if l := list(t, b, issuer, "bob"); l.Mailbox != "bob.builder@example-a.test" || len(l.Messages) != 1 || l.Messages[0].ID != other {
		t.Fatalf("bob's mailbox is %+v", l)
	}

	status, body, h := call(t, b, http.MethodGet, issuer+"/mailboxes/alice/messages/"+id)
	if status != http.StatusOK || !strings.HasPrefix(h.Get("Content-Type"), "application/json") {
		t.Fatalf("read answered %d: %s", status, body)
	}
	var msg apiMessage
	if err := json.Unmarshal(body, &msg); err != nil {
		t.Fatal(err)
	}
	if msg.ID != id || msg.Mailbox != "alice@example-a.test" || msg.Text != text || msg.HTML != html || msg.Truncated ||
		msg.Date != "2026-11-30T09:00:00Z" || len(msg.To) != 1 || msg.To[0].Address != "alice@example-a.test" {
		t.Fatalf("the message is %+v", msg)
	}
	if !slices.Equal(msg.Links, []string{verifyLink}) {
		t.Fatalf("links %q, want the verify-email link once, unescaped", msg.Links)
	}

	if status, body, _ := call(t, b, http.MethodDelete, issuer+"/mailboxes/alice/messages/"+id); status != http.StatusNoContent {
		t.Fatalf("delete answered %d: %s", status, body)
	}
	if f.has(id) || !f.has(other) {
		t.Fatalf("the delete did not remove exactly alice's message")
	}
	if status, _, _ := call(t, b, http.MethodGet, issuer+"/mailboxes/alice/messages/"+id); status != http.StatusNotFound {
		t.Fatalf("a deleted message answered %d", status)
	}

	// Clearing an empty mailbox sends Mailpit nothing: an empty delete would delete every message.
	status, body, _ = call(t, b, http.MethodDelete, issuer+"/mailboxes/alice/messages")
	if status != http.StatusOK || !strings.Contains(string(body), `"deleted":0`) || f.purged || !f.has(other) {
		t.Fatalf("clearing an empty mailbox answered %d %s, purged %v", status, body, f.purged)
	}
	status, body, _ = call(t, b, http.MethodDelete, issuer+"/mailboxes/bob/messages")
	if status != http.StatusOK || !strings.Contains(string(body), `"deleted":1`) || f.has(other) || f.purged {
		t.Fatalf("clearing bob's mailbox answered %d %s", status, body)
	}
}

// A tenant never sees another tenant's mail, nor a mailbox whose address only contains the mailbox's own.
func TestATenantNeverSeesAnotherTenantsMail(t *testing.T) {
	m, f := startMail(t)
	issuerA, issuerB := m.Issuer(mimic.ProfileEntra, "example-a"), m.Issuer(mimic.ProfileGoogle, "example-b")
	mine := f.add("no-reply@example-a.test", []string{"alice@example-a.test"}, nil, "mine", "a", "")
	cc := f.add("no-reply@example-a.test", []string{"someone@example-a.test"}, []string{"Alice@Example-A.test"}, "cc", "c", "")
	theirs := f.add("no-reply@example-b.test", []string{"alice@example-b.test"}, nil, "theirs", "b", "")
	// Mailpit's search matches a substring: each of these is found by "addressed:alice@example-a.test".
	lookalikes := []string{
		f.add("no-reply@example-a.test", []string{"malice@example-a.test"}, nil, "lookalike", "x", ""),
		f.add("no-reply@example-a.test", []string{"alice@example-a.test.example"}, nil, "lookalike", "x", ""),
		f.add("alice@example-a.test", []string{"carol@example-b.test"}, nil, "from alice", "x", ""),
	}

	a := m.HandOff("ci-job-a", []string{actA})
	got := []string{}
	for _, msg := range list(t, a, issuerA, "alice").Messages {
		got = append(got, msg.ID)
	}
	slices.Sort(got)
	want := []string{mine, cc}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("alice of example-a sees %v, want %v", got, want)
	}

	// The other tenant's mailbox, and the other tenant's message by its ID through this tenant's path.
	if status, body, _ := call(t, a, http.MethodGet, issuerB+"/mailboxes/alice/messages"); status != http.StatusForbidden {
		t.Fatalf("a session without example-b's act-as group read its mailbox: %d %s", status, body)
	}
	for _, id := range append([]string{theirs}, lookalikes...) {
		if status, body, _ := call(t, a, http.MethodGet, issuerA+"/mailboxes/alice/messages/"+id); status != http.StatusNotFound {
			t.Fatalf("message %s of another mailbox answered %d: %s", id, status, body)
		}
		if status, _, _ := call(t, a, http.MethodDelete, issuerA+"/mailboxes/alice/messages/"+id); status != http.StatusNotFound || !f.has(id) {
			t.Fatalf("message %s of another mailbox was deleted (%d)", id, status)
		}
	}
	// Clearing alice's mailbox leaves every other mailbox's mail.
	if status, body, _ := call(t, a, http.MethodDelete, issuerA+"/mailboxes/alice/messages"); status != http.StatusOK || !strings.Contains(string(body), `"deleted":2`) {
		t.Fatalf("clear answered %d: %s", status, body)
	}
	if !f.has(theirs) || f.count() != 4 {
		t.Fatalf("clearing alice of example-a removed others' mail: %d left", f.count())
	}

	// An identity of no tenant, "latest", and the other tenant's identity through this tenant's path.
	for _, p := range []string{"/mailboxes/carol/messages", "/mailboxes/alice/messages/latest", "/mailboxes/alice/messages/a.b"} {
		if status, _, _ := call(t, a, http.MethodGet, issuerA+p); status != http.StatusNotFound {
			t.Fatalf("%s answered %d", p, status)
		}
	}

	// No session at all.
	if status, _, _ := call(t, m.Browser(), http.MethodGet, issuerA+"/mailboxes/alice/messages"); status != http.StatusUnauthorized {
		t.Fatalf("no session answered %d", status)
	}
	// The holder of example-b's group sees example-b's alice, and only her.
	b := m.HandOff("ci-job-b", []string{actB})
	if l := list(t, b, issuerB, "alice"); len(l.Messages) != 1 || l.Messages[0].ID != theirs {
		t.Fatalf("alice of example-b sees %+v", l)
	}
}

// Everything from Mailpit is untrusted: the page shows a message's HTML as escaped source, keeps no link but http and
// https, and loads nothing.
func TestTheMailPageEscapesWhatMailpitSends(t *testing.T) {
	m, f := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	evil := `<script>alert(1)</script><img src=x onerror=alert(2)><a href="javascript:alert(3)">x</a>` +
		`<a href='data:text/html,<b>4</b>'>y</a><a href="https://user:pw@rp.example.com/">z</a><a href="` + verifyLink + `">ok</a>`
	id := f.add("no-reply@example-a.test", []string{"alice@example-a.test"}, nil, `<b>"subject"</b>`, "text </pre><script>alert(5)</script>", evil)
	b := m.HandOff("ci-job-1", []string{actA})

	for _, p := range []string{"/mail", "/mail/alice", "/mail/alice/" + id} {
		status, body, h := call(t, b, http.MethodGet, issuer+p)
		if status != http.StatusOK {
			t.Fatalf("%s answered %d: %s", p, status, body)
		}
		if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("%s: content security policy %q", p, csp)
		}
		page := string(body)
		for _, raw := range []string{"<script", "<img", "<b>", `href="javascript:`, `href="data:`, `href='data:`, "user:pw@"} {
			if strings.Contains(strings.ToLower(page), raw) && (raw != "user:pw@" || strings.Contains(page, `href="https://user:pw@`)) {
				t.Fatalf("%s holds %q unescaped:\n%s", p, raw, page)
			}
		}
		if regexp.MustCompile(`<[a-z]+[^>]*\sonerror=`).MatchString(page) {
			t.Fatalf("%s holds an event handler attribute:\n%s", p, page)
		}
	}
	_, body, _ := call(t, b, http.MethodGet, issuer+"/mail/alice/"+id)
	page := string(body)
	for _, want := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;b&gt;&#34;subject&#34;&lt;/b&gt;", "&lt;/pre&gt;&lt;script&gt;alert(5)"} {
		if !strings.Contains(page, want) {
			t.Fatalf("the page does not show %q escaped:\n%s", want, page)
		}
	}
	links := regexp.MustCompile(`<a href="([^"]*)" rel="noopener noreferrer"`).FindAllStringSubmatch(page, -1)
	if len(links) != 1 || links[0][1] != strings.ReplaceAll(verifyLink, "&", "&amp;") {
		t.Fatalf("the page links %q, want the https link alone", links)
	}

	// The API answers the same message as JSON, its HTML a string; the links are http and https only.
	_, body, _ = call(t, b, http.MethodGet, issuer+"/mailboxes/alice/messages/"+id)
	var msg apiMessage
	if err := json.Unmarshal(body, &msg); err != nil || msg.HTML != evil || !slices.Equal(msg.Links, []string{verifyLink}) {
		t.Fatalf("the API answered %s (%v)", body, err)
	}
	if strings.Contains(string(body), "<script") {
		t.Fatalf("the JSON holds markup unescaped: %s", body)
	}
}

// The page's delete takes the session's own token, so a page on another site cannot delete a person's mail.
func TestTheMailPageDeletesWithTheSessionsToken(t *testing.T) {
	m, f := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	id := f.add("no-reply@example-a.test", []string{"alice@example-a.test"}, nil, "one", "a", "")
	id2 := f.add("no-reply@example-a.test", []string{"alice@example-a.test"}, nil, "two", "b", "")
	b := m.HandOff("person-1", []string{actA})
	_, body, _ := call(t, b, http.MethodGet, issuer+"/mail/alice")
	tok := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(string(body))
	if tok == nil {
		t.Fatalf("the mailbox page has no token:\n%s", body)
	}
	post := func(c *http.Client, form url.Values) int {
		res, err := c.PostForm(issuer+"/mail/alice/delete", form)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	other := m.HandOff("person-2", []string{actA})
	for name, code := range map[string]int{
		"no token":                   post(b, url.Values{"id": {id}}),
		"a wrong token":              post(b, url.Values{"id": {id}, "token": {"AAAA"}}),
		"another session's token":    post(other, url.Values{"id": {id}, "token": {tok[1]}}),
		"no session":                 post(m.Browser(), url.Values{"id": {id}, "token": {tok[1]}}),
		"another tenant's act-as":    post(m.HandOff("person-1", []string{actB}), url.Values{"id": {id}, "token": {tok[1]}}),
		"no id and no all (refused)": post(b, url.Values{"token": {tok[1]}}),
	} {
		if code != http.StatusForbidden && code != http.StatusBadRequest {
			t.Fatalf("%s: answered %d", name, code)
		}
	}
	if !f.has(id) {
		t.Fatalf("a refused delete removed the message")
	}
	// The browser follows the redirect back to the mailbox page.
	if code := post(b, url.Values{"id": {id}, "token": {tok[1]}}); code != http.StatusOK || f.has(id) || !f.has(id2) {
		t.Fatalf("the delete answered %d", code)
	}
	if code := post(b, url.Values{"all": {"1"}, "token": {tok[1]}}); code != http.StatusOK || f.count() != 0 || f.purged {
		t.Fatalf("delete all answered %d, %d left, purged %v", code, f.count(), f.purged)
	}
}

// A page without a session sends the person to the sign-in at the stable sluis and back.
func TestTheMailPageSignsInFirst(t *testing.T) {
	m, _ := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	b := m.Browser()
	b.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	status, _, h := call(t, b, http.MethodGet, issuer+"/mail/alice")
	want := "/login?" + url.Values{"next": {"/entra/example-a/mail/alice"}}.Encode()
	if status != http.StatusSeeOther || h.Get("Location") != want {
		t.Fatalf("answered %d to %q", status, h.Get("Location"))
	}
}

// With no Mailpit in the config the mailboxes are off and say so; sign-in works as before.
func TestTheMailboxesAreOffWithoutMailpit(t *testing.T) {
	m := mimictest.Start(t, nil)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	b := m.HandOff("ci-job-1", []string{actA})
	for _, p := range []string{"/mailboxes/alice/messages", "/mail/alice", "/mail"} {
		status, body, _ := call(t, b, http.MethodGet, issuer+p)
		if status != http.StatusNotImplemented || !strings.Contains(string(body), mimic.MailpitURLEnv) {
			t.Fatalf("%s answered %d: %s", p, status, body)
		}
	}
	if c := newRP(t, m, mimic.ProfileEntra, "example-a").signIn(b, "alice"); c["email"] != "alice@example-a.test" {
		t.Fatalf("sign-in with the mailboxes off: %v", c)
	}
}

// A Mailpit that answers too much, an error or nonsense gives a 502, never a partial answer.
func TestAMailSinkThatMisbehavesIsRefused(t *testing.T) {
	m, f := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	b := m.HandOff("ci-job-1", []string{actA})
	for name, h := range map[string]http.HandlerFunc{
		"too large": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"messages":[`+strings.Repeat(" ", 5<<20)+`]}`)
		},
		"an error": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) },
		"not JSON": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>") },
		"a redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:9/", http.StatusFound)
		},
		"a wrong type": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"messages":"x"}`) },
	} {
		f.mu.Lock()
		f.override = h
		f.mu.Unlock()
		if status, body, _ := call(t, b, http.MethodGet, issuer+"/mailboxes/alice/messages"); status != http.StatusBadGateway {
			t.Fatalf("%s: answered %d: %s", name, status, body)
		}
	}
}

// A body longer than mimic passes on is cut, on a character boundary, and marked.
func TestALongMessageIsCut(t *testing.T) {
	m, f := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	id := f.add("no-reply@example-a.test", []string{"alice@example-a.test"}, nil, "long\r\nBcc: x@example.com", strings.Repeat("é", 600<<10), "")
	b := m.HandOff("ci-job-1", []string{actA})
	_, body, _ := call(t, b, http.MethodGet, issuer+"/mailboxes/alice/messages/"+id)
	var msg apiMessage
	if err := json.Unmarshal(body, &msg); err != nil {
		t.Fatal(err)
	}
	if !msg.Truncated || len(msg.Text) > 1<<20 || strings.ContainsRune(msg.Text, '�') || strings.ContainsAny(msg.Subject, "\r\n") {
		t.Fatalf("truncated %v, text %d bytes, subject %q", msg.Truncated, len(msg.Text), msg.Subject)
	}
}

func TestTheMailConfig(t *testing.T) {
	c := mimictest.Config(t, "http://127.0.0.1:9", "http://127.0.0.1:9")
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	if c.Mail.Enabled() || c.Tenants[0].MailDomain != "example-a.test" {
		t.Fatalf("defaults: mail on %v, mail domain %q", c.Mail.Enabled(), c.Tenants[0].MailDomain)
	}
	for name, edit := range map[string]func(*mimic.Config){
		"a real mail domain":           func(c *mimic.Config) { c.Tenants[0].MailDomain = "example-a.com" },
		"a mail domain of two groups":  func(c *mimic.Config) { c.Tenants[1].MailDomain = "example-a.test" },
		"mailpit without a scheme":     func(c *mimic.Config) { c.Mail.MailpitURL = "mimic-mailpit:8025" },
		"mailpit with a user":          func(c *mimic.Config) { c.Mail.MailpitURL = "http://u:p@mimic-mailpit:8025" },
		"mailpit with a trailing /":    func(c *mimic.Config) { c.Mail.MailpitURL = "http://mimic-mailpit:8025/" },
		"mailpit with another scheme":  func(c *mimic.Config) { c.Mail.MailpitURL = "ftp://mimic-mailpit:8025" },
		"mailpit with a query string":  func(c *mimic.Config) { c.Mail.MailpitURL = "http://mimic-mailpit:8025?x=1" },
		"a mail domain that ends .com": func(c *mimic.Config) { c.Tenants[0].MailDomain = "example-a.test.com" },
	} {
		t.Run(name, func(t *testing.T) {
			c := mimictest.Config(t, "http://127.0.0.1:9", "http://127.0.0.1:9")
			edit(c)
			if err := c.Check(); err == nil {
				t.Fatalf("taken")
			}
		})
	}
	// The URL comes from the environment, never from the file.
	t.Setenv(mimic.MailpitURLEnv, "http://mimic-mailpit.mimic.svc.cluster.local:8025")
	if c, err := mimic.LoadConfig("mimic.example.yaml"); err != nil || c.Mail.MailpitURL != "http://mimic-mailpit.mimic.svc.cluster.local:8025" {
		t.Fatalf("the environment's Mailpit URL was not read: %v", err)
	}
	t.Setenv(mimic.MailpitURLEnv, "")
	if c, err := mimic.LoadConfig("mimic.example.yaml"); err != nil || c.Mail.Enabled() {
		t.Fatalf("an empty %s turned the mailboxes on: %v", mimic.MailpitURLEnv, err)
	}
	t.Setenv(mimic.MailpitURLEnv, "ftp://mimic-mailpit")
	if _, err := mimic.LoadConfig("mimic.example.yaml"); err == nil {
		t.Fatalf("a bad %s was taken", mimic.MailpitURLEnv)
	}
	doc, _ := os.ReadFile("mimic.example.yaml")
	if _, err := mimic.ParseConfig(append(doc, []byte("mail: {mailpit_url: http://x}\n")...)); err == nil {
		t.Fatalf("a mail key in the file was taken")
	}
	// Two tenants of one act-as group may share a mail domain; the in-cluster Mailpit is plain http.
	c = mimictest.Config(t, "http://127.0.0.1:9", "http://127.0.0.1:9")
	c.Tenants[1].ActAs, c.Tenants[1].MailDomain = actA, "example-a.test"
	c.Mail.MailpitURL = "http://mimic-mailpit.mimic.svc.cluster.local:8025"
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
}

// A registration test reads the mail of a new user at an address of its own, which no fixed identity holds, through
// the catch-all of the tenant's mail domain, and clears it without touching any other address's mail.
func TestTheCatchAllServesAnAddressOfNoIdentity(t *testing.T) {
	m, f := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	const run = "run-20261130-0042"
	text := "Someone has created an account with this email address.\n\n" + verifyLink + "\n"
	id := f.add("no-reply@example-a.test", []string{run + "@example-a.test"}, nil, "Verify email", text, "")
	id2 := f.add("no-reply@example-a.test", []string{run + "@example-a.test"}, nil, "Again", "again", "")
	// Mailpit's search finds these for "addressed:run-20261130-0042@example-a.test" too; none is that address's.
	others := []string{
		f.add("no-reply@example-a.test", []string{"x" + run + "@example-a.test"}, nil, "longer local part", "x", ""),
		f.add("no-reply@example-a.test", []string{run + "@example-a.test.example"}, nil, "longer domain", "x", ""),
		f.add("no-reply@example-a.test", []string{"alice@example-a.test"}, nil, "alice's", "x", ""),
		f.add(run+"@example-a.test", []string{"bob.builder@example-a.test"}, nil, "from the address", "x", ""),
	}
	b := m.HandOff("ci-job-1", []string{actA})

	// The domain in any case; the answer names the address in lower case.
	for _, addr := range []string{run + "@example-a.test", run + "@Example-A.TEST"} {
		status, body, _ := call(t, b, http.MethodGet, issuer+"/addresses/"+url.PathEscape(addr)+"/messages")
		var l apiList
		if status != http.StatusOK || json.Unmarshal(body, &l) != nil {
			t.Fatalf("%s: list answered %d: %s", addr, status, body)
		}
		got := []string{}
		for _, msg := range l.Messages {
			got = append(got, msg.ID)
		}
		if l.Mailbox != run+"@example-a.test" || !slices.Equal(got, []string{id2, id}) {
			t.Fatalf("%s: the mailbox is %q with %v, want %v", addr, l.Mailbox, got, []string{id2, id})
		}
	}
	status, body, _ := call(t, b, http.MethodGet, issuer+"/addresses/"+run+"@example-a.test/messages/"+id)
	var msg apiMessage
	if status != http.StatusOK || json.Unmarshal(body, &msg) != nil || msg.Mailbox != run+"@example-a.test" ||
		!slices.Equal(msg.Links, []string{verifyLink}) {
		t.Fatalf("read answered %d: %s", status, body)
	}
	// Another address's message by its ID, through this address, is not found, and not deleted.
	for _, other := range append([]string{"latest"}, others...) {
		if status, _, _ := call(t, b, http.MethodGet, issuer+"/addresses/"+run+"@example-a.test/messages/"+other); status != http.StatusNotFound {
			t.Fatalf("message %s of another address answered %d", other, status)
		}
		if status, _, _ := call(t, b, http.MethodDelete, issuer+"/addresses/"+run+"@example-a.test/messages/"+other); status != http.StatusNotFound {
			t.Fatalf("message %s of another address: delete answered %d", other, status)
		}
	}
	if status, body, _ := call(t, b, http.MethodDelete, issuer+"/addresses/"+run+"@example-a.test/messages/"+id); status != http.StatusNoContent || f.has(id) {
		t.Fatalf("delete answered %d: %s", status, body)
	}
	status, body, _ = call(t, b, http.MethodDelete, issuer+"/addresses/"+run+"@example-a.test/messages")
	if status != http.StatusOK || !strings.Contains(string(body), `"deleted":1`) || f.has(id2) || f.purged {
		t.Fatalf("clear answered %d: %s", status, body)
	}
	for _, other := range others {
		if !f.has(other) {
			t.Fatalf("clearing the address removed %s, another address's mail", other)
		}
	}
	// Clearing it again, empty, sends Mailpit no delete at all.
	status, body, _ = call(t, b, http.MethodDelete, issuer+"/addresses/"+run+"@example-a.test/messages")
	if status != http.StatusOK || !strings.Contains(string(body), `"deleted":0`) || f.purged || f.count() != len(others) {
		t.Fatalf("clearing an empty address answered %d %s, purged %v", status, body, f.purged)
	}
	// A fixed identity's address is an address of the catch-all too, and its mailbox route is unchanged.
	if l := list(t, b, issuer, "alice"); len(l.Messages) != 1 || l.Messages[0].ID != others[2] {
		t.Fatalf("alice's mailbox is %+v", l)
	}
	if status, body, _ := call(t, b, http.MethodGet, issuer+"/addresses/alice@example-a.test/messages"); status != http.StatusOK ||
		!strings.Contains(string(body), others[2]) {
		t.Fatalf("alice's address answered %d: %s", status, body)
	}
}

// The catch-all takes an address at the tenant's own mail domain alone: never another tenant's domain, a domain
// that only starts or ends like it, nor a local part outside the conservative dot-atom.
func TestTheCatchAllRefusesAnotherDomain(t *testing.T) {
	m, f := startMail(t)
	issuerA, issuerB := m.Issuer(mimic.ProfileEntra, "example-a"), m.Issuer(mimic.ProfileGoogle, "example-b")
	theirs := f.add("no-reply@example-b.test", []string{"run-1@example-b.test"}, nil, "theirs", "b", "")
	lookalikes := map[string]string{}
	for _, addr := range []string{"x@example-a.test.evil", "x@sub.example-a.test", "x@example-a.tes", "x@xexample-a.test"} {
		lookalikes[addr] = f.add("no-reply@example-a.test", []string{addr}, nil, "lookalike", "x", "")
	}
	a := m.HandOff("ci-job-a", []string{actA})

	refused := []string{
		"run-1@example-b.test", // another tenant's mail domain, through this tenant's path
		"x@example-a.test.evil", "x@sub.example-a.test", "x@example-a.tes", "x@xexample-a.test",
		"x@example-a.test@example-b.test", "x", "@example-a.test", "x@", "x@@example-a.test",
		".x@example-a.test", "x.@example-a.test", "x..y@example-a.test", `"x"@example-a.test`, "x y@example-a.test",
		"x%40example-b.test@example-a.test", "x/y@example-a.test", "x?y@example-a.test", "x#y@example-a.test",
		"é@example-a.test", strings.Repeat("x", 65) + "@example-a.test",
	}
	for _, addr := range refused {
		for _, method := range []string{http.MethodGet, http.MethodDelete} {
			u := issuerA + "/addresses/" + url.PathEscape(addr) + "/messages"
			status, body, _ := call(t, a, method, u)
			if status != http.StatusNotFound || !strings.Contains(string(body), `"not_found"`) {
				t.Fatalf("%s %q answered %d: %s", method, addr, status, body)
			}
		}
		if status, _, _ := call(t, a, http.MethodGet, issuerA+"/mail/"+url.PathEscape(addr)); status != http.StatusNotFound && !strings.Contains(addr, "/") {
			t.Fatalf("the page of %q answered %d", addr, status)
		}
	}
	if !f.has(theirs) || f.count() != 1+len(lookalikes) || f.purged {
		t.Fatalf("a refused address deleted mail: %d left", f.count())
	}
	// The longest local part is taken.
	if status, body, _ := call(t, a, http.MethodGet, issuerA+"/addresses/"+strings.Repeat("x", 64)+"@example-a.test/messages"); status != http.StatusOK {
		t.Fatalf("a local part of 64 answered %d: %s", status, body)
	}
	// The other tenant's path takes its own address only with its own act-as group.
	if status, _, _ := call(t, a, http.MethodGet, issuerB+"/addresses/run-1@example-b.test/messages"); status != http.StatusForbidden {
		t.Fatalf("a session without example-b's act-as answered %d", status)
	}
	if status, _, _ := call(t, m.Browser(), http.MethodGet, issuerA+"/addresses/run-1@example-a.test/messages"); status != http.StatusUnauthorized {
		t.Fatalf("no session answered %d", status)
	}
	bs := m.HandOff("ci-job-b", []string{actB})
	if status, body, _ := call(t, bs, http.MethodGet, issuerB+"/addresses/run-1@example-b.test/messages"); status != http.StatusOK ||
		!strings.Contains(string(body), theirs) {
		t.Fatalf("example-b's own address answered %d: %s", status, body)
	}
	if status, _, _ := call(t, bs, http.MethodGet, issuerB+"/addresses/x@example-a.test/messages"); status != http.StatusNotFound {
		t.Fatalf("example-a's domain through example-b answered %d", status)
	}
}

// Mailpit's search matches a substring: the catch-all mailbox of alice@ never holds malice@'s mail, and clearing
// one never deletes the other's.
func TestTheCatchAllKeepsSubstringAddressesApart(t *testing.T) {
	m, f := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	alice := f.add("no-reply@example-a.test", []string{"run-alice@example-a.test"}, nil, "a", "a", "")
	malice := f.add("no-reply@example-a.test", []string{"mrun-alice@example-a.test"}, nil, "m", "m", "")
	b := m.HandOff("ci-job-1", []string{actA})
	ids := func(addr string) []string {
		_, body, _ := call(t, b, http.MethodGet, issuer+"/addresses/"+addr+"/messages")
		var l apiList
		_ = json.Unmarshal(body, &l)
		out := []string{}
		for _, msg := range l.Messages {
			out = append(out, msg.ID)
		}
		return out
	}
	if got := ids("run-alice@example-a.test"); !slices.Equal(got, []string{alice}) {
		t.Fatalf("run-alice sees %v", got)
	}
	if got := ids("mrun-alice@example-a.test"); !slices.Equal(got, []string{malice}) {
		t.Fatalf("mrun-alice sees %v", got)
	}
	status, body, _ := call(t, b, http.MethodDelete, issuer+"/addresses/run-alice@example-a.test/messages")
	if status != http.StatusOK || !strings.Contains(string(body), `"deleted":1`) || f.has(alice) || !f.has(malice) {
		t.Fatalf("clearing run-alice answered %d %s; malice's mail kept %v", status, body, f.has(malice))
	}
}

// The page of an address of the catch-all, with its delete bound to the session and the address.
func TestTheMailPageOfAnAddress(t *testing.T) {
	m, f := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	addr := "run-7@example-a.test"
	id := f.add("no-reply@example-a.test", []string{addr}, nil, "<b>hi</b>", "x", "<script>alert(1)</script>")
	keep := f.add("no-reply@example-a.test", []string{"run-8@example-a.test"}, nil, "keep", "y", "")
	b := m.HandOff("person-1", []string{actA})
	status, body, _ := call(t, b, http.MethodGet, issuer+"/mail")
	if status != http.StatusOK || !strings.Contains(string(body), "Every other address at example-a.test") {
		t.Fatalf("the mailboxes page answered %d:\n%s", status, body)
	}
	status, body, _ = call(t, b, http.MethodGet, issuer+"/mail/"+addr)
	if status != http.StatusOK || !strings.Contains(string(body), "<h1>"+addr+"</h1>") || !strings.Contains(string(body), "/mail/"+addr+"/"+id) {
		t.Fatalf("the address page answered %d:\n%s", status, body)
	}
	tok := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(string(body))
	status, body, _ = call(t, b, http.MethodGet, issuer+"/mail/"+addr+"/"+id)
	if status != http.StatusOK || strings.Contains(string(body), "<script") || strings.Contains(string(body), "<b>hi") {
		t.Fatalf("the message page answered %d:\n%s", status, body)
	}
	post := func(path string, form url.Values) int {
		res, err := b.PostForm(issuer+path, form)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	// The token of one address does not delete through another address, nor through an identity.
	for _, p := range []string{"/mail/run-8@example-a.test/delete", "/mail/alice/delete"} {
		if code := post(p, url.Values{"all": {"1"}, "token": {tok[1]}}); code != http.StatusForbidden || !f.has(keep) {
			t.Fatalf("%s with another mailbox's token answered %d", p, code)
		}
	}
	if code := post("/mail/x@example-b.test/delete", url.Values{"all": {"1"}, "token": {tok[1]}}); code != http.StatusNotFound {
		t.Fatalf("another tenant's domain answered %d", code)
	}
	if code := post("/mail/"+addr+"/delete", url.Values{"all": {"1"}, "token": {tok[1]}}); code != http.StatusOK || f.has(id) || !f.has(keep) || f.purged {
		t.Fatalf("delete all answered %d", code)
	}
}
