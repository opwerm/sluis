package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// operatorHolds is `sluis persons` (ADR 0099) with two test users: alice, whom the local policy makes the operator,
// holds bob, whose refresh and new sign-in are then refused, and releases them. It leaves bob released.
func operatorHolds(ctx context.Context, cfg *config) error {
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
	op, held := browsers[0], browsers[1]
	for _, s := range browsers {
		if _, err := s.login(ctx); err != nil {
			return err
		}
	}
	// A hold that an earlier run left is taken away first.
	if _, err := op.operate(ctx, "persons", "release", "--person", bob); err != nil {
		return err
	}
	const reason = "smoke: a hold of the run"

	// A person without the rule is refused, and the operator cannot hold or release themselves.
	for _, args := range [][]string{{"hold", "--person", alice, "--reason", reason}, {"release", "--person", alice}, {"holds"}} {
		if err := held.operatorRefused(ctx, "persons", "persons.denied", args...); err != nil {
			return fmt.Errorf("a person without the rule: %w", err)
		}
	}
	for _, args := range [][]string{{"hold", "--person", alice, "--reason", reason}, {"release", "--person", alice}} {
		if err := op.operatorRefused(ctx, "persons", "persons.self", args...); err != nil {
			return fmt.Errorf("the operator on themselves: %w", err)
		}
	}

	if _, err := op.operate(ctx, "persons", "hold", "--person", bob, "--reason", reason); err != nil {
		return err
	}
	if err := held.refused(ctx); err != nil {
		return fmt.Errorf("the refresh of a held person: %w", err)
	}
	// The identity provider still knows the browser, so no one-time password is asked.
	a, err := held.newAuthRequest(ctx, nil)
	if err != nil {
		return err
	}
	back, err := held.driver.Authorize(ctx, a.url, held.creds)
	if err != nil {
		return fmt.Errorf("the sign-in of a held person: %w", err)
	}
	if q := back.Query(); q.Get("error") != "access_denied" || q.Get("code") != "" {
		return fmt.Errorf("the sign-in of a held person: error %q, want access_denied and no code", q.Get("error"))
	}
	if err := op.holdShown(ctx, bob, alice, reason); err != nil {
		return err
	}
	fmt.Println("the operator holds another person, whose refresh and new sign-in are refused")

	if _, err := op.operate(ctx, "persons", "release", "--person", bob); err != nil {
		return err
	}
	signIn := func() error {
		// The CLI's cache is emptied, so that the next login is a new sign-in.
		if err := os.RemoveAll(filepath.Join(held.home, "sluis", "tokens")); err != nil {
			return err
		}
		_, err := held.login(ctx)
		return err
	}
	if err := signIn(); err != nil {
		return fmt.Errorf("the sign-in after the release: %w", err)
	}
	fmt.Println("released, the person signs in again")

	// With --end-sign-ins the sign-ins end too, and stay ended after a release.
	if _, err := op.operate(ctx, "persons", "hold", "--person", bob, "--reason", reason, "--end-sign-ins"); err != nil {
		return err
	}
	if _, err := op.operate(ctx, "persons", "release", "--person", bob); err != nil {
		return err
	}
	if err := held.refused(ctx); err != nil {
		return fmt.Errorf("a sign-in that the hold ended: %w", err)
	}
	if err := signIn(); err != nil {
		return fmt.Errorf("the sign-in after the second release: %w", err)
	}
	return nil
}

// holdShown wants `sluis persons holds` to show the hold of person, with who set it and why.
func (s *session) holdShown(ctx context.Context, person, by, reason string) error {
	out, err := s.operate(ctx, "persons", "holds", "--output", "json")
	if err != nil {
		return err
	}
	var o struct {
		Persons struct {
			Holds []struct {
				Person string   `json:"person"`
				HeldBy []string `json:"held_by"`
				Reason string   `json:"reason"`
			} `json:"holds"`
		} `json:"persons"`
	}
	if err := json.Unmarshal([]byte(out), &o); err != nil {
		return fmt.Errorf("sluis persons holds --output json: %w", err)
	}
	for _, h := range o.Persons.Holds {
		if h.Person == person && h.Reason == reason && slices.Contains(h.HeldBy, by) {
			return nil
		}
	}
	return fmt.Errorf("sluis persons holds does not show the hold among %d", len(o.Persons.Holds))
}
