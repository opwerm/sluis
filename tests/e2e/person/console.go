package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
)

const (
	// consoleHost is the host of the console of the local installation, and the only origin whose calls it takes.
	consoleHost   = "sluis-console.dev.local.test"
	consoleOrigin = "https://" + consoleHost
	consolePeople = "PeopleService"
	consoleSelf   = "OperatorService"
)

// consolePage is a page of the console in one browser, as far as the API sees it: the cookies of the console's host and the headers
// that a browser and the bundle put on a call. It holds no token, for a page gets none.
type consolePage struct {
	s      *session
	hc     *http.Client
	origin string
}

// newConsolePage opens the console in the browser of s, whose sign-in then ends at the console's host.
func newConsolePage(s *session) (*consolePage, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	hc := *s.hc
	hc.Jar = jar
	s.driver.Stop = func(u *url.URL) bool { return u.Hostname() == consoleHost }
	return &consolePage{s: s, hc: &hc, origin: consoleOrigin}, nil
}

// call makes one call of the API. A refusal is an error with the reason that the page gets, and nothing else is read of it.
func (c *consolePage) call(ctx context.Context, service, method string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, consoleOrigin+"/api/sluis.console.v2alpha1."+service+"/"+method, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sluis-Console-Api", "1")
	req.Header.Set("Origin", c.origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		return fmt.Errorf("%s: the answer may be kept", method)
	}
	if res.StatusCode != http.StatusOK {
		var p struct {
			Reason string `json:"reason"`
		}
		if res.Header.Get("Content-Type") != "application/problem+json" || json.Unmarshal(b, &p) != nil || p.Reason == "" {
			return fmt.Errorf("%s: status %d with no reason", method, res.StatusCode)
		}
		return &consoleRefusal{method: method, reason: p.Reason}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s: the answer is not JSON: %w", method, err)
	}
	return nil
}

// consoleRefusal is a refusal of the API, with the reason that the page acts on.
type consoleRefusal struct{ method, reason string }

func (r *consoleRefusal) Error() string { return r.method + ": refused with " + r.reason }

// wantRefusal wants err to be a refusal for that reason.
func wantRefusal(err error, reason string) error {
	var r *consoleRefusal
	if errors.As(err, &r) && r.reason == reason {
		return nil
	}
	if err == nil {
		return fmt.Errorf("want a refusal with %s, got an answer", reason)
	}
	return fmt.Errorf("want a refusal with %s: %w", reason, err)
}

// signIn goes the way of the page: StartSignIn, the sign-in of sluis, the page /callback and FinishSignIn.
func (c *consolePage) signIn(ctx context.Context, again bool) error {
	var start struct {
		URL string `json:"url"`
	}
	if err := c.call(ctx, consoleSelf, "StartSignIn", map[string]bool{"again": again}, &start); err != nil {
		return err
	}
	back, err := c.s.driver.Authorize(ctx, start.URL, c.s.creds)
	if err != nil {
		return err
	}
	if err := c.page(ctx, back.String()); err != nil {
		return err
	}
	q := back.Query()
	if q.Get("code") == "" {
		return fmt.Errorf("the sign-in at the console ended with %q and no code", q.Get("error"))
	}
	return c.call(ctx, consoleSelf, "FinishSignIn", map[string]string{"code": q.Get("code"), "state": q.Get("state"), "iss": q.Get("iss")}, nil)
}

// page wants an address of the console to be its page, with the policy that keeps every other script out.
func (c *consolePage) page(ctx context.Context, address string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return err
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	csp := res.Header.Get("Content-Security-Policy")
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") || !bytes.Contains(b, []byte("<html")) {
		return fmt.Errorf("the console's %s answered %d and no page", req.URL.Path, res.StatusCode)
	}
	if !strings.HasPrefix(csp, "default-src 'none'; script-src 'self';") || strings.Contains(csp, "unsafe") || res.Header.Get("Cache-Control") != "no-store" {
		return fmt.Errorf("the console's page has the policy %q and Cache-Control %q", csp, res.Header.Get("Cache-Control"))
	}
	return nil
}

// person is one entry of ListPeople.
type consolePerson struct {
	Account string `json:"account"`
	Hold    *struct {
		Reason string `json:"reason"`
	} `json:"hold"`
}

func (c *consolePage) person(ctx context.Context, account string) (*consolePerson, error) {
	var out struct {
		People []consolePerson `json:"people"`
	}
	if err := c.call(ctx, consolePeople, "ListPeople", struct{}{}, &out); err != nil {
		return nil, err
	}
	for i := range out.People {
		if out.People[i].Account == account {
			return &out.People[i], nil
		}
	}
	return nil, fmt.Errorf("the console lists %d people and not the one who signed in", len(out.People))
}

// consoleOperates is the console (ADR 0111) through its API, without a browser: alice, whom the local policy makes the operator, signs
// in at the console, sees bob, ends everything of bob in two steps, blocks bob in two steps and lifts the block. It leaves bob released.
func consoleOperates(ctx context.Context, cfg *config) error {
	bob, err := cfg.upstreamPerson("bob")
	if err != nil {
		return err
	}
	alice, err := cfg.upstreamPerson("alice")
	if err != nil {
		return err
	}
	var browsers [2]*session
	for i, user := range []string{"alice", "bob"} {
		s, err := newSession(cfg, user)
		if err != nil {
			return err
		}
		defer s.close()
		browsers[i] = s
	}
	held := browsers[1]
	if _, err := held.login(ctx); err != nil {
		return err
	}
	c, err := newConsolePage(browsers[0])
	if err != nil {
		return err
	}

	// Nobody is signed in, and a page of another host gets nothing at all.
	if err := c.page(ctx, consoleOrigin+"/people"); err != nil {
		return err
	}
	if err := wantRefusal(c.call(ctx, consolePeople, "ListPeople", struct{}{}, nil), "REASON_SIGNED_OUT"); err != nil {
		return fmt.Errorf("without a sign-in: %w", err)
	}
	other := *c
	other.origin = issuer
	if err := wantRefusal(other.call(ctx, consoleSelf, "StartSignIn", struct{}{}, nil), "REASON_NOT_ALLOWED"); err != nil {
		return fmt.Errorf("a page of the issuer's host: %w", err)
	}
	if err := c.signIn(ctx, false); err != nil {
		return fmt.Errorf("the sign-in at the console: %w", err)
	}
	if err := wantRefusal(other.call(ctx, consolePeople, "ListPeople", struct{}{}, nil), "REASON_NOT_ALLOWED"); err != nil {
		return fmt.Errorf("a page of the issuer's host, with the cookie: %w", err)
	}
	if err := c.call(ctx, consoleSelf, "WhoAmI", struct{}{}, nil); err != nil {
		return err
	}
	fmt.Println("an operator signs in at the console, and a call from another host is refused")

	// What a dangerous call needs is a sign-in of the last minutes, so the operator proves who they are once more.
	if err := c.signIn(ctx, true); err != nil {
		return fmt.Errorf("signing in again: %w", err)
	}
	if _, err := c.person(ctx, bob); err != nil {
		return err
	}
	if err := c.endsAll(ctx, bob, held); err != nil {
		return err
	}
	fmt.Println("the operator ends every sign-in of another person in two steps, whose refresh is then refused")

	if err := c.holds(ctx, bob, alice, held); err != nil {
		return err
	}
	fmt.Println("the operator blocks another person in two steps, whose sign-in is then refused, and lifts the block")

	if err := c.call(ctx, consoleSelf, "SignOut", struct{}{}, nil); err != nil {
		return err
	}
	if err := wantRefusal(c.call(ctx, consoleSelf, "WhoAmI", struct{}{}, nil), "REASON_SIGNED_OUT"); err != nil {
		return fmt.Errorf("after the sign-out: %w", err)
	}

	// Bob holds no grant of an operator, so the client of the console gives no code for them.
	b, err := newConsolePage(held)
	if err != nil {
		return err
	}
	if err := b.signIn(ctx, false); err == nil {
		return errors.New("a person without the grant signed in at the console")
	}
	return wantRefusal(b.call(ctx, consolePeople, "ListPeople", struct{}{}, nil), "REASON_SIGNED_OUT")
}

// endsAll shows and ends everything of person, whose refresh is then refused.
func (c *consolePage) endsAll(ctx context.Context, person string, held *session) error {
	var list struct {
		SignIns []json.RawMessage `json:"signIns"`
	}
	if err := c.call(ctx, consolePeople, "ListSignIns", map[string]string{"person": person}, &list); err != nil {
		return err
	}
	if len(list.SignIns) == 0 {
		return errors.New("the console lists no sign-in of a person who is signed in")
	}
	var shown struct {
		Handle      string `json:"handle"`
		SessionsEnd int    `json:"sessionsEnd"`
	}
	if err := c.call(ctx, consolePeople, "PrepareEnd", map[string]any{"person": person, "all": true}, &shown); err != nil {
		return err
	}
	if shown.Handle == "" || shown.SessionsEnd == 0 {
		return fmt.Errorf("the first step shows %d sessions that end", shown.SessionsEnd)
	}
	if err := wantRefusal(c.call(ctx, consolePeople, "ConfirmHold", map[string]string{"person": person, "handle": shown.Handle}, nil), "REASON_OUTDATED"); err != nil {
		return fmt.Errorf("the handle of an ending as one of a block: %w", err)
	}
	confirm := map[string]string{"person": person, "handle": shown.Handle}
	var ended struct {
		SessionsEnded int  `json:"sessionsEnded"`
		Incomplete    bool `json:"incomplete"`
	}
	if err := c.call(ctx, consolePeople, "ConfirmEnd", confirm, &ended); err != nil {
		return err
	}
	if ended.SessionsEnded < shown.SessionsEnd || ended.Incomplete {
		return fmt.Errorf("the second step ended %d of %d sessions (incomplete: %v)", ended.SessionsEnded, shown.SessionsEnd, ended.Incomplete)
	}
	if err := held.refused(ctx); err != nil {
		return fmt.Errorf("the refresh after the ending: %w", err)
	}
	return nil
}

// holds blocks person, sees the block and lifts it. The operator cannot block themselves.
func (c *consolePage) holds(ctx context.Context, person, self string, held *session) error {
	const reason = "smoke: a block from the console"
	if err := wantRefusal(c.call(ctx, consolePeople, "PrepareHold", map[string]string{"person": self, "reason": reason}, nil), "REASON_SELF"); err != nil {
		return fmt.Errorf("the operator on themselves: %w", err)
	}
	var shown struct {
		Handle string `json:"handle"`
	}
	if err := c.call(ctx, consolePeople, "PrepareHold", map[string]string{"person": person, "reason": reason}, &shown); err != nil {
		return err
	}
	if err := c.call(ctx, consolePeople, "ConfirmHold", map[string]string{"person": person, "handle": shown.Handle}, nil); err != nil {
		return err
	}
	if err := held.signInRefused(ctx); err != nil {
		return err
	}
	p, err := c.person(ctx, person)
	if err != nil {
		return err
	}
	if p.Hold == nil || p.Hold.Reason != reason {
		return errors.New("the console does not show the block and its reason")
	}
	if err := c.call(ctx, consolePeople, "Release", map[string]string{"person": person}, nil); err != nil {
		return err
	}
	if err := held.newLogin(ctx); err != nil {
		return fmt.Errorf("the sign-in after the block: %w", err)
	}
	return nil
}
