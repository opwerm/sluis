package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
)

// rootHolds is `sluis persons --local` (ADR 0105): root on the node holds alice, the only operator of the local policy, who
// cannot hold themselves and whom nobody else can hold. Their refresh, their next sign-in and every operator's command are
// then refused, and after root's release they sign in and work again. No step of root has a sign-in.
func rootHolds(ctx context.Context, cfg *config) (err error) {
	alice, err := cfg.upstreamPerson("alice")
	if err != nil {
		return err
	}
	// A hold that an earlier run left is taken away first, and this run leaves none, also when a step fails.
	release := func() error {
		_, err := cfg.persons(ctx, "release", "--person", alice)
		return err
	}
	if err := release(); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()

	op, err := newSession(cfg, "alice")
	if err != nil {
		return err
	}
	defer op.close()
	if _, err := op.login(ctx); err != nil {
		return err
	}
	if _, err := op.operate(ctx, "persons", "holds"); err != nil {
		return fmt.Errorf("the operator before the hold: %w", err)
	}

	const reason = "smoke: root holds the operator"
	out, err := cfg.persons(ctx, "hold", "--person", alice, "--reason", reason, "--output", "json")
	if err != nil {
		return err
	}
	var done struct {
		Persons struct {
			Held         bool   `json:"held"`
			SignInsEnded uint32 `json:"sign_ins_ended"`
		} `json:"persons"`
	}
	if err := json.Unmarshal([]byte(out), &done); err != nil || !done.Persons.Held || done.Persons.SignInsEnded == 0 {
		return fmt.Errorf("sluis persons hold --local printed %s, want a hold and ended sign-ins", firstLine(out))
	}
	if err := op.refused(ctx); err != nil {
		return fmt.Errorf("the refresh of the held operator: %w", err)
	}
	if err := op.signInRefused(ctx); err != nil {
		return err
	}
	if _, err := op.operate(ctx, "persons", "release", "--person", alice); err == nil {
		return errors.New("the held operator could still call sluis persons")
	}

	if out, err = cfg.persons(ctx, "holds", "--output", "json"); err != nil {
		return err
	}
	var listed struct {
		Persons struct {
			Holds []struct {
				Person     string   `json:"person"`
				HeldBy     []string `json:"held_by"`
				HeldByNode string   `json:"held_by_node"`
				Reason     string   `json:"reason"`
			} `json:"holds"`
		} `json:"persons"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil {
		return fmt.Errorf("sluis persons holds --local --output json: %w", err)
	}
	shown := false
	for _, h := range listed.Persons.Holds {
		shown = shown || (h.Person == alice && h.HeldByNode == localNode && len(h.HeldBy) == 0 && h.Reason == reason)
	}
	if !shown {
		return fmt.Errorf("sluis persons holds --local does not show the hold of root among %d", len(listed.Persons.Holds))
	}
	fmt.Println("root on the node holds the only operator, whose refresh, new sign-in and commands are refused")

	if err := release(); err != nil {
		return err
	}
	if err := op.newLogin(ctx); err != nil {
		return fmt.Errorf("the sign-in of the operator after the release: %w", err)
	}
	if _, err := op.operate(ctx, "persons", "holds"); err != nil {
		return fmt.Errorf("the operator after the release: %w", err)
	}
	fmt.Println("released by root, the operator signs in and works again")
	return nil
}

// localNode is the name of the one node of the local installation (tools/gen/compose).
const localNode = "node-1"

// persons runs `sluis persons <command> --local` as root in a container that has session's admin socket and nothing else: no
// network, and no sign-in. The capability opens a socket that session's user owns.
func (c *config) persons(ctx context.Context, command string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", append([]string{ //nolint:gosec // the arguments are built here
		"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
		"--security-opt", "no-new-privileges:true", "--user", "0:0", "-v", c.project + "_run-session:/run/sluis/session:ro", "-v", c.cli + ":/sluis:ro",
		"--entrypoint", "/sluis", c.image(), "persons", command, "--local", "--boundary", kvBoundary,
	}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("sluis persons %s --local: %w: %s", command, err, firstLine(stderr.String()+stdout.String()))
	}
	return stdout.String(), nil
}
