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
	for _, args := range [][]string{
		{"hold", "--person", alice, "--reason", reason}, {"release", "--person", alice}, {"holds"}, {"logouts", "--person", alice},
	} {
		if err := held.operatorRefused(ctx, "persons", "persons.denied", args...); err != nil {
			return fmt.Errorf("a person without the rule: %w", err)
		}
	}
	for _, args := range [][]string{{"hold", "--person", alice, "--reason", reason}, {"release", "--person", alice}} {
		if err := op.operatorRefused(ctx, "persons", "persons.self", args...); err != nil {
			return fmt.Errorf("the operator on themselves: %w", err)
		}
	}

	// The sign-in is kept here, so that it is the hold that refuses the refresh.
	if _, err := op.operate(ctx, "persons", "hold", "--person", bob, "--reason", reason, "--keep-sign-ins"); err != nil {
		return err
	}
	if err := held.refused(ctx); err != nil {
		return fmt.Errorf("the refresh of a held person: %w", err)
	}
	if err := held.signInRefused(ctx); err != nil {
		return err
	}
	if err := op.holdShown(ctx, bob, alice, reason); err != nil {
		return err
	}
	fmt.Println("the operator holds another person, whose refresh and new sign-in are refused")

	if _, err := op.operate(ctx, "persons", "release", "--person", bob); err != nil {
		return err
	}
	if err := held.newLogin(ctx); err != nil {
		return fmt.Errorf("the sign-in after the release: %w", err)
	}
	fmt.Println("released, the person signs in again")

	// Without --keep-sign-ins the sign-ins end too, and stay ended after a release. The hold says where they were, and so does the
	// command that lists it, for the operator and for root on the node (ADR 0108). The CLI declares no logout address, and it is the
	// only program of the person here: no program of this installation has an address that answers.
	if err := cliNotTold(op.operate(ctx, "persons", "hold", "--person", bob, "--reason", reason, "--output", "json")); err != nil {
		return fmt.Errorf("the hold: %w", err)
	}
	if err := cliNotTold(op.operate(ctx, "persons", "logouts", "--person", bob, "--output", "json")); err != nil {
		return fmt.Errorf("the operator lists the programs: %w", err)
	}
	if err := cliNotTold(cfg.persons(ctx, "logouts", "--person", bob, "--output", "json")); err != nil {
		return fmt.Errorf("root lists the programs: %w", err)
	}
	fmt.Println("the hold and sluis persons logouts show the program that was not told, because it has no logout address")
	if _, err := op.operate(ctx, "persons", "release", "--person", bob); err != nil {
		return err
	}
	if err := held.refused(ctx); err != nil {
		return fmt.Errorf("a sign-in that the hold ended: %w", err)
	}
	if err := held.newLogin(ctx); err != nil {
		return fmt.Errorf("the sign-in after the second release: %w", err)
	}
	return nil
}

// cliNotTold wants the programs of a `sluis persons` command to hold the CLI as one that nobody told, for want of an address.
func cliNotTold(out string, err error) error {
	if err != nil {
		return err
	}
	var o struct {
		Persons struct {
			Programs []struct {
				Client   string `json:"client"`
				State    string `json:"state"`
				Sessions int    `json:"sessions"`
			} `json:"programs"`
			NotShown string `json:"programs_not_shown"`
		} `json:"persons"`
	}
	if err := json.Unmarshal([]byte(out), &o); err != nil {
		return fmt.Errorf("the output is not JSON: %w", err)
	}
	for _, p := range o.Persons.Programs {
		if p.Client == cliID && p.State == "no_address" && p.Sessions > 0 {
			return nil
		}
	}
	return fmt.Errorf("the programs %v do not hold %s without a logout address (not shown: %q)", o.Persons.Programs, cliID, o.Persons.NotShown)
}

// signInRefused wants a new sign-in of a held person to end with access_denied and no code. The identity provider still knows
// the browser, so no one-time password is asked.
func (s *session) signInRefused(ctx context.Context) error {
	a, err := s.newAuthRequest(ctx, nil)
	if err != nil {
		return err
	}
	back, err := s.driver.Authorize(ctx, a.url, s.creds)
	if err != nil {
		return fmt.Errorf("the sign-in of a held person: %w", err)
	}
	if q := back.Query(); q.Get("error") != "access_denied" || q.Get("code") != "" {
		return fmt.Errorf("the sign-in of a held person: error %q, want access_denied and no code", q.Get("error"))
	}
	return nil
}

// newLogin empties the CLI's cache, so that the login is a new sign-in.
func (s *session) newLogin(ctx context.Context) error {
	if err := os.RemoveAll(filepath.Join(s.home, "sluis", "tokens")); err != nil {
		return err
	}
	_, err := s.login(ctx)
	return err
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
