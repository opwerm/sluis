package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/truvity/sluis/v2/kits/go/cli"
)

func run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = cli.Run(context.Background(), "yubikey-piv",
		cli.Commands{Serve: serve, Check: check}, flags, args, &out, &errb)
	return code, out.String(), errb.String()
}

// configAndState makes a config directory beside a state directory and returns their paths. The config directory holds no
// KeyPlan: the flags only need it to be there.
func configAndState(t *testing.T) (configDir, stateDir string) {
	t.Helper()
	base := t.TempDir()
	configDir = filepath.Join(base, "config")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir = filepath.Join(base, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return configDir, stateDir
}

// pinFlags are the flags of the PIN release check, with a config directory that is there.
func pinFlags(t *testing.T) []string {
	t.Helper()
	c, st := configAndState(t)
	return []string{"--config-dir", c, "--state-dir", st}
}

func TestServeNeedsEveryFlag(t *testing.T) {
	base := t.TempDir()
	config, state := configAndState(t)
	full := map[string]string{
		"--environment":  "development",
		"--socket":       filepath.Join(base, "s"),
		"--admin-socket": filepath.Join(base, "a"),
		"--node":         "node-a",
		"--config-dir":   config,
		"--state-dir":    state,
	}
	for missing := range full {
		var args []string
		for k, v := range full {
			if k != missing {
				args = append(args, k, v)
			}
		}
		if code, _, stderr := run(t, append([]string{"serve"}, args...)...); code != cli.ExitUsage {
			t.Errorf("without %s: exit %d, want 2; stderr: %s", missing, code, stderr)
		}
	}
}

func TestTheEnvironmentIsCheckedBeforeAnythingIsOpened(t *testing.T) {
	base := t.TempDir()
	socket, admin := filepath.Join(base, "s"), filepath.Join(base, "a")
	code, _, _ := run(t, "serve", "--environment", "prod", "--socket", socket, "--admin-socket", admin, "--node", "n")
	if code != cli.ExitUsage {
		t.Fatalf("exit %d, want 2", code)
	}
	for _, p := range []string{socket, admin} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s was made", p)
		}
	}
}

func TestSerialAndGIDMustBeNumbers(t *testing.T) {
	base := t.TempDir()
	args := []string{"serve", "--environment", "development", "--socket", filepath.Join(base, "s"),
		"--admin-socket", filepath.Join(base, "a"), "--node", "n"}
	args = append(args, pinFlags(t)...)
	if code, _, _ := run(t, append(args, "--socket-gid", "owner")...); code != cli.ExitUsage {
		t.Errorf("a gid that is not a number: exit %d, want 2", code)
	}
	if code, _, _ := run(t, "check", "--serial", "x"); code != cli.ExitUsage {
		t.Errorf("a serial that is not a number: exit %d, want 2", code)
	}
}

// replaceHarden swaps the hardening step for fn until the test ends, so a test does not harden the test process and does not depend on
// the memory lock the host allows.
func replaceHarden(t *testing.T, fn func(context.Context) (context.Context, context.CancelFunc, error)) {
	t.Helper()
	old := hardenFn
	hardenFn = fn
	t.Cleanup(func() { hardenFn = old })
}

// noHarden is a hardening step that does nothing.
func noHarden(ctx context.Context) (context.Context, context.CancelFunc, error) {
	return ctx, func() {}, nil
}

func TestHardeningComesAfterTheFlagsAndBeforeTheKeyPlanIsRead(t *testing.T) {
	base := t.TempDir()
	configDir, stateDir := configAndState(t)
	late := configDir + "-late"
	calls := 0
	replaceHarden(t, func(ctx context.Context) (context.Context, context.CancelFunc, error) {
		calls++
		// The config directory is made only now: had serve looked at it before hardening, it would have refused it as missing.
		if err := os.Mkdir(late, 0o700); err != nil {
			t.Error(err)
		}
		return noHarden(ctx)
	})
	valid := []string{"serve", "--environment", "development", "--socket", filepath.Join(base, "s"),
		"--admin-socket", filepath.Join(base, "a"), "--node", "n", "--state-dir", stateDir}
	if code, _, _ := run(t, valid...); code != cli.ExitUsage || calls != 0 {
		t.Fatalf("without --config-dir: exit %d, hardened %d times; want a usage error and no hardening", code, calls)
	}
	// The config directory is named but not there yet: only the harden step makes it, so a refusal that names it as missing
	// would mean it was read first.
	code, _, stderr := run(t, append(valid, "--config-dir", late)...)
	if calls != 1 {
		t.Fatalf("hardened %d times, want once", calls)
	}
	if strings.Contains(stderr, "is missing") {
		t.Fatalf("exit %d; stderr: %s (the config directory was read before hardening)", code, stderr)
	}
	// A missing flag, and a serial a staging driver lacks, are refused before the step.
	calls = 0
	if code, _, _ := run(t, "serve", "--environment", "staging", "--socket", filepath.Join(base, "s"), "--admin-socket", filepath.Join(base, "a"),
		"--node", "n", "--config-dir", configDir, "--state-dir", stateDir); code != cli.ExitUsage || calls != 0 {
		t.Fatalf("staging without a serial: exit %d, hardened %d times; want a usage error and no hardening", code, calls)
	}
}

func TestAHardeningThatFailsStopsTheStart(t *testing.T) {
	base := t.TempDir()
	replaceHarden(t, func(context.Context) (context.Context, context.CancelFunc, error) {
		return nil, nil, errors.New("the process cannot be hardened")
	})
	socket := filepath.Join(base, "s")
	code, _, stderr := run(t, append([]string{"serve", "--environment", "development", "--socket", socket, "--admin-socket", filepath.Join(base, "a"),
		"--node", "n"}, pinFlags(t)...)...)
	if code == cli.ExitOK || !strings.Contains(stderr, "cannot be hardened") {
		t.Fatalf("exit %d; stderr: %s", code, stderr)
	}
	if _, err := os.Lstat(socket); err == nil {
		t.Fatal("the socket was made")
	}
}

// A config directory that is not there stops the start before a socket is made; and the old --bootstrap flag is gone: no
// configuration is signed, so there is no publisher key to name.
func TestAMissingConfigDirectoryIsRefusedAndBootstrapIsGone(t *testing.T) {
	replaceHarden(t, noHarden)
	base := t.TempDir()
	socket := filepath.Join(base, "s")
	common := []string{"serve", "--environment", "development", "--socket", socket, "--admin-socket", filepath.Join(base, "a"), "--node", "n", "--state-dir", base}
	code, _, stderr := run(t, append(common, "--config-dir", filepath.Join(base, "missing"))...)
	if code == cli.ExitOK || !strings.Contains(stderr, "config directory") {
		t.Fatalf("exit %d; stderr: %s", code, stderr)
	}
	if _, err := os.Lstat(socket); err == nil {
		t.Fatal("the socket was made")
	}
	if code, _, _ := run(t, append(common, "--bootstrap", filepath.Join(base, "bootstrap.yaml"))...); code != cli.ExitUsage {
		t.Errorf("--bootstrap: exit %d, want 2", code)
	}
}

func TestVersion(t *testing.T) {
	code, stdout, _ := run(t, "version")
	if code != cli.ExitOK || !strings.HasPrefix(stdout, "yubikey-piv ") {
		t.Fatalf("exit %d; %q", code, stdout)
	}
}

func TestOutsideDevelopmentTheSerialIsRequired(t *testing.T) {
	base := t.TempDir()
	args := append([]string{"--socket", filepath.Join(base, "s"), "--admin-socket", filepath.Join(base, "a"), "--node", "n"}, pinFlags(t)...)
	for _, env := range []string{"staging", "production"} {
		if code, _, stderr := run(t, append([]string{"serve", "--environment", env}, args...)...); code != cli.ExitUsage || !strings.Contains(stderr, "--serial") {
			t.Errorf("serve in %s without a serial: exit %d; %s", env, code, stderr)
		}
		if code, _, _ := run(t, "check", "--environment", env); code != cli.ExitUsage {
			t.Errorf("check in %s without a serial: exit %d, want 2", env, code)
		}
	}
	if code, _, _ := run(t, "check"); code != cli.ExitUsage {
		t.Errorf("check with no environment (staging) and no serial: exit %d, want 2", code)
	}
}
