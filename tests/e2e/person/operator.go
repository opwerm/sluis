package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// operatorSessions is `sluis sessions` (ADR 0098) with two test users: alice, whom the local policy makes the operator,
// lists the browser sign-ins of bob, ends one by its number and then all, and bob, who has no rule for it, is refused.
func operatorSessions(ctx context.Context, cfg *config) error {
	bob, err := cfg.upstreamPerson("bob")
	if err != nil {
		return err
	}
	alice, err := cfg.upstreamPerson("alice")
	if err != nil {
		return err
	}
	var browsers [3]*session
	for i, user := range []string{"alice", "bob", "bob"} {
		s, err := newSession(cfg, user)
		if err != nil {
			return err
		}
		defer s.close()
		browsers[i] = s
	}
	op, first, second := browsers[0], browsers[1], browsers[2]
	if _, err := op.login(ctx); err != nil {
		return err
	}
	// Sign-ins that earlier runs left are ended first, so that the list is the two browsers of this step. bob signs in
	// before that: until a first sign-in no person is linked to the account.
	if _, err := first.login(ctx); err != nil {
		return err
	}
	if _, err := op.sessions(ctx, "end", "--person", bob, "--all"); err != nil {
		return err
	}
	// The CLI's cache is emptied, so that the next login is a new sign-in.
	if err := os.RemoveAll(filepath.Join(first.home, "sluis", "tokens")); err != nil {
		return err
	}
	for _, s := range []*session{first, second} {
		if _, err := s.login(ctx); err != nil {
			return err
		}
	}
	// A person without the rule is refused, for another's sign-ins and for their own.
	for _, person := range []string{alice, bob} {
		if err := first.sessionsDenied(ctx, "list", "--person", person); err != nil {
			return fmt.Errorf("a person without the rule: %w", err)
		}
	}
	if n, err := op.signInsListed(ctx, bob); err != nil || n != 2 {
		return fmt.Errorf("sluis sessions list shows %d sign-ins, want 2 (%w)", n, err)
	}
	// Nobody allowed an agent for this person, so the list of agent sessions is empty.
	if out, err := op.sessions(ctx, "list", "--person", bob); err != nil || !strings.Contains(out, "no agent sessions") {
		return fmt.Errorf("sluis sessions list does not say that there is no agent session (%w)", err)
	}
	// The newest is listed first, so entry 1 is the second browser.
	if _, err := op.sessions(ctx, "end", "--person", bob, "--session", "1"); err != nil {
		return err
	}
	if err := second.refused(ctx); err != nil {
		return fmt.Errorf("the ended browser: %w", err)
	}
	if n, err := op.signInsListed(ctx, bob); err != nil || n != 1 {
		return fmt.Errorf("sluis sessions list shows %d sign-ins after one was ended, want 1 (%w)", n, err)
	}
	fmt.Println("the operator ended one sign-in of another person, whose refresh token is refused")
	if _, err := op.sessions(ctx, "end", "--person", bob, "--all"); err != nil {
		return err
	}
	if err := first.refused(ctx); err != nil {
		return fmt.Errorf("the other browser after --all: %w", err)
	}
	if n, err := op.signInsListed(ctx, bob); err != nil || n != 0 {
		return fmt.Errorf("sluis sessions list shows %d sign-ins after --all, want none (%w)", n, err)
	}
	fmt.Println("the operator ended every sign-in of the person; a person without the rule was refused")
	return nil
}

// upstreamPerson is a test user as `--person` names one: the upstream of the local installation and the value of its
// subject claim, which the run reads from the file that local-up wrote (tools/harness/upstream-subjects).
func (c *config) upstreamPerson(user string) (string, error) {
	b, err := os.ReadFile(filepath.Join(c.root, ".cache", "local", "subjects"))
	if err != nil {
		return "", fmt.Errorf("the subjects of the test users: %w", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == user {
			return "workforce/" + f[1], nil
		}
	}
	return "", fmt.Errorf("the subjects of the test users name no %s", user)
}

// sessions runs `sluis sessions` and returns what it printed.
func (s *session) sessions(ctx context.Context, args ...string) (string, error) {
	return s.operate(ctx, "sessions", args...)
}

// operate runs a command of an operator, `sluis sessions` or `sluis persons`, and returns what it printed.
func (s *session) operate(ctx context.Context, group string, args ...string) (string, error) {
	cmd := s.cliCmd(ctx, append([]string{group}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("sluis %s %s: %w: %s", group, args[0], err, firstLine(stderr.String()+stdout.String()))
	}
	return stdout.String(), nil
}

// sessionsDenied runs `sluis sessions` and wants `session` to refuse it: exit 3, with the reason of the service and not
// of a token exchange that failed before the call.
func (s *session) sessionsDenied(ctx context.Context, args ...string) error {
	return s.operatorRefused(ctx, "sessions", "sessions.denied", args...)
}

// operatorRefused runs a command of an operator and wants the refusal with this reason.
func (s *session) operatorRefused(ctx context.Context, group, reason string, args ...string) error {
	out, err := s.operate(ctx, group, append(args, "--output", "json")...)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return fmt.Errorf("sluis %s %s ended well, want %s", group, args[0], reason)
	case errors.As(err, &exit) && exit.ExitCode() == 3 && strings.Contains(out, `"`+reason+`"`):
		return nil
	}
	return fmt.Errorf("want %s: %w", reason, err)
}

// signInsListed is how many sign-ins `sluis sessions list` shows for the person.
func (s *session) signInsListed(ctx context.Context, person string) (int, error) {
	out, err := s.sessions(ctx, "list", "--person", person, "--output", "json")
	if err != nil {
		return 0, err
	}
	var o struct {
		Sessions struct {
			SignIns []json.RawMessage `json:"sign_ins"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(out), &o); err != nil {
		return 0, fmt.Errorf("sluis sessions list --output json: %w", err)
	}
	return len(o.Sessions.SignIns), nil
}
