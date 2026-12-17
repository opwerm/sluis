package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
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

// bootstrapFile writes a bootstrap file with one publisher key, made at test time, and returns its path and a state
// directory beside it.
func bootstrapFile(t *testing.T) (path, stateDir string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum384(der)
	var b strings.Builder
	b.WriteString("boundary: test\nstart_timeout: 30s\n" + destinations + "publishers:\n  - kid: test-publisher\n    public_key: |\n")
	for l := range strings.SplitSeq(strings.TrimRight(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "\n"), "\n") {
		fmt.Fprintf(&b, "      %s\n", l)
	}
	fmt.Fprintf(&b, "    spki_sha384: %q\n", hex.EncodeToString(sum[:]))
	base := t.TempDir()
	path = filepath.Join(base, "bootstrap.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir = filepath.Join(base, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return path, stateDir
}

// pinFlags are the flags of the PIN release check, with a valid bootstrap file.
func pinFlags(t *testing.T) []string {
	t.Helper()
	b, st := bootstrapFile(t)
	return []string{"--bootstrap", b, "--state-dir", st}
}

func TestServeNeedsEveryFlag(t *testing.T) {
	base := t.TempDir()
	bootstrap, state := bootstrapFile(t)
	full := map[string]string{
		"--environment":  "development",
		"--socket":       filepath.Join(base, "s"),
		"--admin-socket": filepath.Join(base, "a"),
		"--node":         "node-a",
		"--bootstrap":    bootstrap,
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

func TestHardeningComesAfterTheFlagsAndBeforeTheBootstrapFileIsRead(t *testing.T) {
	base := t.TempDir()
	bootstrap := filepath.Join(base, "bootstrap.yaml")
	calls := 0
	replaceHarden(t, func(ctx context.Context) (context.Context, context.CancelFunc, error) {
		calls++
		// The file is made only now: had serve read it before hardening, the read would have failed.
		if err := os.WriteFile(bootstrap, []byte("boundary: test\n"+destinations), 0o600); err != nil {
			t.Error(err)
		}
		return noHarden(ctx)
	})
	valid := []string{"serve", "--environment", "development", "--socket", filepath.Join(base, "s"),
		"--admin-socket", filepath.Join(base, "a"), "--node", "n", "--state-dir", base}
	if code, _, _ := run(t, valid...); code != cli.ExitUsage || calls != 0 {
		t.Fatalf("without --bootstrap: exit %d, hardened %d times; want a usage error and no hardening", code, calls)
	}
	code, _, stderr := run(t, append(valid, "--bootstrap", bootstrap)...)
	if calls != 1 {
		t.Fatalf("hardened %d times, want once", calls)
	}
	if code == cli.ExitOK || !strings.Contains(stderr, "publishers") || strings.Contains(stderr, "cannot be read") {
		t.Fatalf("exit %d; stderr: %s (want the refusal of the file that hardening let be read)", code, stderr)
	}
	// A missing flag, and a serial a staging driver lacks, are refused before the step.
	calls = 0
	if code, _, _ := run(t, "serve", "--environment", "staging", "--socket", filepath.Join(base, "s"), "--admin-socket", filepath.Join(base, "a"),
		"--node", "n", "--bootstrap", bootstrap, "--state-dir", base); code != cli.ExitUsage || calls != 0 {
		t.Fatalf("staging without a serial: exit %d, hardened %d times; want a usage error and no hardening", code, calls)
	}
}

func TestAHardeningThatFailsStopsTheStart(t *testing.T) {
	base := t.TempDir()
	replaceHarden(t, func(context.Context) (context.Context, context.CancelFunc, error) {
		return nil, nil, errors.New("the process cannot be hardened")
	})
	bootstrap, state := bootstrapFile(t)
	socket := filepath.Join(base, "s")
	code, _, stderr := run(t, "serve", "--environment", "development", "--socket", socket, "--admin-socket", filepath.Join(base, "a"),
		"--node", "n", "--bootstrap", bootstrap, "--state-dir", state)
	if code == cli.ExitOK || !strings.Contains(stderr, "cannot be hardened") {
		t.Fatalf("exit %d; stderr: %s", code, stderr)
	}
	if _, err := os.Lstat(socket); err == nil {
		t.Fatal("the socket was made")
	}
}

func TestABootstrapFileWithoutPublishersIsRefused(t *testing.T) {
	replaceHarden(t, noHarden)
	base := t.TempDir()
	bootstrap := filepath.Join(base, "bootstrap.yaml")
	if err := os.WriteFile(bootstrap, []byte("boundary: test\n"+destinations), 0o600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(base, "s")
	code, _, stderr := run(t, "serve", "--environment", "development", "--socket", socket, "--admin-socket", filepath.Join(base, "a"),
		"--node", "n", "--bootstrap", bootstrap, "--state-dir", base)
	if code == cli.ExitOK || !strings.Contains(stderr, "publishers") {
		t.Fatalf("exit %d; stderr: %s", code, stderr)
	}
	if _, err := os.Lstat(socket); err == nil {
		t.Fatal("the socket was made")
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

// destinations are the four destinations a bootstrap file must have: the driver reads none of them, and the schema of the
// whole file is applied before it reads the publishers (REQ-DATA-038).
const destinations = "config_source: { driver: file, socket: /run/sluis/store/test/config-source.sock }\nsecret_source: { driver: credential, socket: /run/sluis/store/test/secret-source.sock }\ndurable: { driver: rqlite, socket: /run/sluis/store/test/durable.sock }\ntemp: { driver: rqlite, socket: /run/sluis/store/test/temp.sock }\n"
