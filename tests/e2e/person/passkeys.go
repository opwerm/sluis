package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// The addresses that the two passkey pages post to.
const (
	registerPath = "/passkeys/register"
	signinPath   = "/passkeys/signin"
)

// passkeyOptionsRE is where both pages keep the options of the ceremony.
var passkeyOptionsRE = regexp.MustCompile(`data-options="([^"]+)"`)

// operatorRemovesPasskey is `sluis persons passkeys` and `remove-passkey` (ADR 0106) with two test users: bob adds two passkeys,
// alice, whom the local policy makes the operator, removes one, which is then refused while the other one signs in, and root on the
// node removes the last. Every passkey that bob has is removed at the start and at the end, by root.
func operatorRemovesPasskey(ctx context.Context, cfg *config) (err error) {
	bob, err := cfg.upstreamPerson("bob")
	if err != nil {
		return err
	}
	alice, err := cfg.upstreamPerson("alice")
	if err != nil {
		return err
	}
	op, err := newSession(cfg, "alice")
	if err != nil {
		return err
	}
	defer op.close()
	person, err := newSession(cfg, "bob")
	if err != nil {
		return err
	}
	defer person.close()
	// The sign-in comes first: a person exists from the first one on.
	for _, s := range []*session{op, person} {
		if _, err := s.login(ctx); err != nil {
			return err
		}
	}
	if err := cfg.forgetPasskeys(ctx, bob); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, cfg.forgetPasskeys(ctx, bob)) }()

	stolen, err := person.addPasskey(ctx, false)
	if err != nil {
		return fmt.Errorf("the first passkey: %w", err)
	}
	kept, err := person.addPasskey(ctx, true)
	if err != nil {
		return fmt.Errorf("the second passkey: %w", err)
	}
	if err := person.passkeySignIn(ctx, stolen); err != nil {
		return fmt.Errorf("the sign-in with the first passkey: %w", err)
	}

	// A person without the rule is refused, and the operator cannot remove a passkey of their own.
	const some = "aaaaaaaaaaaa"
	for _, args := range [][]string{{"passkeys", "--person", alice}, {"remove-passkey", "--person", alice, "--passkey", some}} {
		if err := person.operatorRefused(ctx, "persons", "persons.denied", args...); err != nil {
			return fmt.Errorf("a person without the rule: %w", err)
		}
	}
	if err := op.operatorRefused(ctx, "persons", "persons.self", "remove-passkey", "--person", alice, "--passkey", some); err != nil {
		return fmt.Errorf("the operator on themselves: %w", err)
	}

	list, err := passkeysOf(op.operate(ctx, "persons", "passkeys", "--person", bob, "--output", "json"))
	if err != nil {
		return err
	}
	id := ""
	for _, p := range list {
		if p.Class == "hardware" && p.LastUsed != "" {
			id = p.ID
		}
	}
	if len(list) != 2 || id == "" {
		return fmt.Errorf("sluis persons passkeys shows %d passkeys, want two, and the first one used", len(list))
	}

	// The short id of the list is enough. The CLI's sign-in of the person ends with the removal.
	out, err := op.operate(ctx, "persons", "remove-passkey", "--person", bob, "--passkey", id[:12], "--output", "json")
	if err != nil {
		return err
	}
	var done struct {
		Persons struct {
			Passkey      string  `json:"passkey"`
			Removed      bool    `json:"removed"`
			Left         *uint32 `json:"passkeys_left"`
			SignInsEnded uint32  `json:"sign_ins_ended"`
		} `json:"persons"`
	}
	if err := json.Unmarshal([]byte(out), &done); err != nil {
		return fmt.Errorf("sluis persons remove-passkey --output json: %w", err)
	}
	if p := done.Persons; p.Passkey != id || !p.Removed || p.Left == nil || *p.Left != 1 || p.SignInsEnded == 0 {
		return fmt.Errorf("sluis persons remove-passkey printed %s, want the passkey removed, one left and ended sign-ins", firstLine(out))
	}
	if err := person.refused(ctx); err != nil {
		return fmt.Errorf("the refresh of the person after the removal: %w", err)
	}
	if err := person.passkeyRefused(ctx, stolen); err != nil {
		return fmt.Errorf("the removed passkey: %w", err)
	}
	if err := person.passkeySignIn(ctx, kept); err != nil {
		return fmt.Errorf("the sign-in with the passkey that was kept: %w", err)
	}
	fmt.Println("the operator removed one of two passkeys: it is refused, the other one signs in, and the sign-ins of before ended")

	// Root on the node removes the last one, with no sign-in.
	if list, err = cfg.passkeys(ctx, bob); err != nil {
		return err
	}
	if len(list) != 1 || list[0].ID == id {
		return fmt.Errorf("sluis persons passkeys --local shows %d passkeys, want the one that was kept", len(list))
	}
	if _, err := cfg.persons(ctx, "remove-passkey", "--person", bob, "--passkey", list[0].ID); err != nil {
		return err
	}
	if err := person.passkeyRefused(ctx, kept); err != nil {
		return fmt.Errorf("the passkey that root removed: %w", err)
	}
	if err := person.newLogin(ctx); err != nil {
		return fmt.Errorf("the sign-in at the identity provider after the last passkey was removed: %w", err)
	}
	fmt.Println("root on the node removed the last passkey, and the person signs in at the identity provider")
	return nil
}

// listedPasskey is one passkey of `sluis persons passkeys --output json`.
type listedPasskey struct {
	ID       string `json:"id"`
	Class    string `json:"class"`
	LastUsed string `json:"last_used_at"`
}

func passkeysOf(out string, err error) ([]listedPasskey, error) {
	if err != nil {
		return nil, err
	}
	var o struct {
		Persons struct {
			Passkeys []listedPasskey `json:"passkeys"`
		} `json:"persons"`
	}
	if err := json.Unmarshal([]byte(out), &o); err != nil {
		return nil, fmt.Errorf("sluis persons passkeys --output json: %w", err)
	}
	return o.Persons.Passkeys, nil
}

// passkeys are the passkeys of the person, as root on the node lists them.
func (c *config) passkeys(ctx context.Context, person string) ([]listedPasskey, error) {
	return passkeysOf(c.persons(ctx, "passkeys", "--person", person, "--output", "json"))
}

// forgetPasskeys removes every passkey of the person, as root on the node.
func (c *config) forgetPasskeys(ctx context.Context, person string) error {
	list, err := c.passkeys(ctx, person)
	if err != nil {
		return err
	}
	for _, p := range list {
		if _, err := c.persons(ctx, "remove-passkey", "--person", person, "--passkey", p.ID, "--keep-sign-ins"); err != nil {
			return err
		}
	}
	return nil
}

// addPasskey adds a passkey of the person: a fresh sign-in at the identity provider ends at the registration page, whose options the
// software authenticator answers.
func (s *session) addPasskey(ctx context.Context, synced bool) (*softKey, error) {
	key, err := newSoftKey(issuer, synced)
	if err != nil {
		return nil, err
	}
	// The driver stops where the form of the page posts to, and holds the page.
	stop := s.driver.Stop
	s.driver.Stop = func(x *url.URL) bool { return x.Path == registerPath || stop(x) }
	at, err := s.driver.Authorize(ctx, issuer+"/passkeys/add", s.creds)
	s.driver.Stop = stop
	if err != nil {
		return nil, err
	}
	if at.Path != registerPath || s.driver.Last == nil {
		return nil, fmt.Errorf("the sign-in ended at %s and not at the registration page", at.Path)
	}
	options, err := passkeyOptions(string(s.driver.Last.Body), "passkey-register")
	if err != nil {
		return nil, err
	}
	answer, err := key.create(options)
	if err != nil {
		return nil, err
	}
	res, body, err := s.browse(ctx, issuer+registerPath, url.Values{"response": {answer}})
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `data-sluis-page="passkey-done"`) {
		return nil, fmt.Errorf("the registration answered %d, not the page that says it is done", res.StatusCode)
	}
	return key, nil
}

// passkeyAnswer starts a sign-in in a browser that has no session and answers its page with the passkey.
func (s *session) passkeyAnswer(ctx context.Context, key *softKey) (a *authRequest, res *http.Response, body string, err error) {
	if a, err = s.newAuthRequest(ctx, nil); err != nil {
		return nil, nil, "", err
	}
	at, err := url.Parse(issuer)
	if err != nil {
		return nil, nil, "", err
	}
	// The mark that the registration left stays, so the browser is offered the passkey.
	s.driver.Jar().SetCookies(at, []*http.Cookie{{Name: "__Host-sluis_session", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}})
	if res, body, err = s.browse(ctx, a.url, nil); err != nil {
		return nil, nil, "", err
	}
	if res.StatusCode != http.StatusOK {
		return nil, nil, "", fmt.Errorf("the sign-in answered %d, not the page with the passkey", res.StatusCode)
	}
	options, err := passkeyOptions(body, "passkey-signin")
	if err != nil {
		return nil, nil, "", err
	}
	answer, err := key.get(options)
	if err != nil {
		return nil, nil, "", err
	}
	res, body, err = s.browse(ctx, issuer+signinPath, url.Values{"response": {answer}})
	return a, res, body, err
}

// passkeySignIn wants the passkey to sign in: the client gets a code, and the code an ID token.
func (s *session) passkeySignIn(ctx context.Context, key *softKey) error {
	a, res, body, err := s.passkeyAnswer(ctx, key)
	if err != nil {
		return err
	}
	m := refreshRE.FindStringSubmatch(body)
	if res.StatusCode != http.StatusOK || m == nil {
		return fmt.Errorf("the passkey was answered with %d, not the way back to the client", res.StatusCode)
	}
	back, err := url.Parse(html.UnescapeString(m[1]))
	if err != nil {
		return errors.New("the way back to the client is not a URL")
	}
	if q := back.Query(); q.Get("state") != a.state || q.Get("code") == "" {
		return fmt.Errorf("the sign-in ended with the error %q and no code", q.Get("error"))
	}
	_, _, err = s.redeem(a, back.Query().Get("code"))
	return err
}

// passkeyRefused wants a sign-in with the passkey to end at the page of a refused one.
func (s *session) passkeyRefused(ctx context.Context, key *softKey) error {
	_, res, body, err := s.passkeyAnswer(ctx, key)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, `data-sluis-page="passkey-signin-error"`) {
		return fmt.Errorf("it was answered with %d, not the page of a refused passkey", res.StatusCode)
	}
	return nil
}

// passkeyOptions reads the options of the ceremony from the page.
func passkeyOptions(body, page string) ([]byte, error) {
	m := passkeyOptionsRE.FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, `data-sluis-page="`+page+`"`) {
		return nil, fmt.Errorf("the page is not %s with its options", page)
	}
	return []byte(html.UnescapeString(m[1])), nil
}
