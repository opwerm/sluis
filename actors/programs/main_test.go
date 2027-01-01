//go:build sluis_test

package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"sluis.id/kits/go/cli"
)

func run(args ...string) (code int, out string) {
	var stdout, stderr bytes.Buffer
	var f flags
	code = cli.Run(context.Background(), "programs", commands(&f), f.add, args, &stdout, &stderr)
	return code, stdout.String() + stderr.String()
}

func TestVersion(t *testing.T) {
	if code, out := run("version"); code != cli.ExitOK || out == "" {
		t.Fatalf("version exited %d: %q", code, out)
	}
}

// verifies: REQ-KEYS-328
//
// It starts only when it was told where to listen and with which certificate: an installation that did not turn it on has no
// port open.
func TestServeAndCheckNeedTheirFlags(t *testing.T) {
	all := []string{"--boundary", "dev", "--listen", "127.0.0.1:0", "--tls-cert", "/nonexistent/tls.crt", "--tls-key", "/nonexistent/tls.key"}
	for _, command := range []string{"serve", "check"} {
		if code, _ := run(command); code != cli.ExitUsage {
			t.Errorf("%s exited %d, want usage (2)", command, code)
		}
		for i := 0; i < len(all); i += 2 {
			args := append(append([]string{command}, all[:i]...), all[i+2:]...)
			if code, _ := run(args...); code != cli.ExitUsage {
				t.Errorf("%v exited %d, want usage (2)", args, code)
			}
		}
	}
	if code, _ := run(append([]string{"serve", "--socket", "/nonexistent/x.sock"}, all...)...); code != cli.ExitUsage {
		t.Errorf("a Unix socket: exited %d, want usage (2)", code)
	}
}

func TestCheckAndServeFailWithoutAStore(t *testing.T) {
	args := []string{
		"--boundary", "dev", "--store-socket", "/nonexistent/store.sock", "--transport-socket", "/nonexistent/emit.sock",
		"--key-socket", "/nonexistent/key.sock", "--policy-socket", "/nonexistent/policy.sock",
		"--listen", "127.0.0.1:0", "--tls-cert", "/nonexistent/tls.crt", "--tls-key", "/nonexistent/tls.key",
	}
	if code, _ := run(append([]string{"check"}, args...)...); code != cli.ExitRefused {
		t.Errorf("check exited %d, want refused (3)", code)
	}
	if code, out := run(append([]string{"serve", "--open-port"}, args...)...); code != cli.ExitFailed || !strings.Contains(out, "the Boundary cannot be read") {
		t.Errorf("serve exited %d, want an error (1): %s", code, out)
	}
}

// verifies: REQ-KEYS-373
//
// A start without systemd opens nothing by itself, and says what opens the port.
func TestServeNeedsThePortOfSystemd(t *testing.T) {
	args := []string{"serve", "--boundary", "dev", "--listen", "127.0.0.1:8443", "--tls-cert", "/nonexistent/tls.crt", "--tls-key", "/nonexistent/tls.key"}
	if code, out := run(args...); code != cli.ExitFailed || !strings.Contains(out, "systemd handed over no port") {
		t.Errorf("exited %d, want an error (1): %s", code, out)
	}
}

// The hardening comes before everything else, and a host that does not allow it stops the start.
func TestTheProcessIsHardenedFirst(t *testing.T) {
	old := hardenFn
	t.Cleanup(func() { hardenFn = old })
	called := 0
	hardenFn = func(context.Context) (context.Context, context.CancelFunc, error) {
		called++
		return nil, nil, errors.New("the memory cannot be locked")
	}
	if code, out := run("serve", "--lock-memory"); called != 1 || code != cli.ExitFailed || !strings.Contains(out, "the memory cannot be locked") {
		t.Errorf("called %d times, exited %d: %s", called, code, out)
	}
	if code, _ := run("serve"); called != 1 || code != cli.ExitUsage {
		t.Errorf("without the flag: called %d times, exited %d", called, code)
	}
}
