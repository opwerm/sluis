package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var entriesRE = regexp.MustCompile(`name="entries" value="([^"]+)"`)

// refreshToken is the refresh token that the CLI cached at its sign-in, and where it is taken.
func (s *session) refreshToken() (token, endpoint string, err error) {
	files, _ := filepath.Glob(filepath.Join(s.home, "sluis", "tokens", "*.json"))
	if len(files) != 1 {
		return "", "", fmt.Errorf("the CLI's token cache holds %d files, want 1", len(files))
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		return "", "", err
	}
	var set struct {
		RefreshToken  string `json:"refresh_token"`
		TokenEndpoint string `json:"token_endpoint"`
	}
	if json.Unmarshal(b, &set) != nil || set.RefreshToken == "" {
		return "", "", errors.New("the CLI's token cache holds no refresh token")
	}
	return set.RefreshToken, set.TokenEndpoint, nil
}

// refused holds the refresh token of this browser's CLI to be refused.
func (s *session) refused(ctx context.Context) error {
	token, endpoint, err := s.refreshToken()
	if err != nil {
		return err
	}
	st, body, err := s.post(ctx, endpoint, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {cliID}})
	if err != nil {
		return err
	}
	if st != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		return fmt.Errorf("the refresh token answered %d, want 400 invalid_grant", st)
	}
	return nil
}

// sessionsAction presses a button of the page of the person's sign-ins.
func (s *session) sessionsAction(ctx context.Context, shown, end, marker string) (string, error) {
	m := entriesRE.FindStringSubmatch(shown)
	if m == nil {
		return "", errors.New("the page has no list of sign-ins")
	}
	return s.submit(ctx, shown, issuer+"/sessions", url.Values{"entries": {html.UnescapeString(m[1])}, "end": {end}}, marker)
}

// ownSessions is the page of a person's own sign-ins with two browsers of the person: both are listed, one ends the other,
// whose refresh token is then refused, and then the person signs out everywhere.
func ownSessions(ctx context.Context, cfg *config) error {
	var browsers [2]*session
	for i := range browsers {
		s, err := newSession(cfg, "alice")
		if err != nil {
			return err
		}
		defer s.close()
		browsers[i] = s
	}
	a, b := browsers[0], browsers[1]
	address := issuer + "/sessions"

	// Sign-ins that earlier steps and earlier runs left are ended first, so that the list is the two browsers of this step.
	if _, err := a.login(ctx); err != nil {
		return err
	}
	shown, err := a.page(ctx, address)
	if err != nil {
		return fmt.Errorf("the page of sign-ins: %w", err)
	}
	if _, err := a.sessionsAction(ctx, shown, "everywhere", "signed-out-everywhere"); err != nil {
		return err
	}
	for _, s := range browsers {
		// The CLI's cache is emptied, so that the next login is a new sign-in.
		if err := os.RemoveAll(filepath.Join(s.home, "sluis", "tokens")); err != nil {
			return err
		}
		if _, err := s.login(ctx); err != nil {
			return err
		}
	}
	if shown, err = a.page(ctx, address); err != nil {
		return fmt.Errorf("the page of sign-ins: %w", err)
	}
	if n := strings.Count(shown, `data-sluis-session="`); n != 2 || !strings.Contains(shown, `data-sluis-session="this"`) {
		return fmt.Errorf("the page lists %d sign-ins, want this browser and the other one", n)
	}
	// The step of the agent ended its session, so the page says that there is none.
	if !strings.Contains(shown, `data-sluis-agents="none"`) {
		return errors.New("the page of sign-ins does not say that no agent acts for the person")
	}
	// This browser is entry 0, so the other one is entry 1.
	after, err := a.sessionsAction(ctx, shown, "1", "sessions")
	if err != nil {
		return err
	}
	if n := strings.Count(after, `data-sluis-session="`); n != 1 {
		return fmt.Errorf("the page lists %d sign-ins after one was ended, want 1", n)
	}
	if err := b.refused(ctx); err != nil {
		return fmt.Errorf("the ended browser: %w", err)
	}
	fmt.Println("one browser ended the other, whose refresh token is refused")
	if _, err := a.sessionsAction(ctx, after, "everywhere", "signed-out-everywhere"); err != nil {
		return err
	}
	if err := a.refused(ctx); err != nil {
		return fmt.Errorf("this browser after everywhere: %w", err)
	}
	gone, err := a.page(ctx, address)
	if err != nil {
		return err
	}
	if !strings.Contains(gone, `data-sluis-page="sessions-none"`) {
		return errors.New("the browser still has a sign-in after everywhere")
	}
	fmt.Println("signed out everywhere")
	return nil
}
