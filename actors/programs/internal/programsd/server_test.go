//go:build sluis_test

package programsd

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

// verifies: REQ-KEYS-327
//
// The actor serves only a boundary for development, and says why it does not start, however the port was opened.
func TestAnotherBoundaryThanOneForDevelopmentIsNotServed(t *testing.T) {
	e := newActors(t)
	for _, environment := range []string{"production", "staging", "Development", "", "development "} {
		e.store.set("boundary", "default", &configv2alpha1.Boundary{Environment: environment, TrustDomain: testDomain})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		err := e.server.Run(ctx, e.listen)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "development") || !strings.Contains(err.Error(), "REQ-DEPLOY-047") {
			t.Errorf("%q: %v", environment, err)
		}
		handed := Listen{Address: "192.0.2.11:8443", CertFile: e.listen.CertFile, KeyFile: e.listen.KeyFile}
		for _, l := range []Listen{e.listen, handed} {
			if bad := e.server.Check(t.Context(), l); !slices.Equal(bad, []string{"boundary.environment"}) {
				t.Errorf("%q: the check of %q says %v", environment, l.Address, bad)
			}
		}
	}
}

// The check names an address that a port from systemd can never have.
func TestTheCheckReadsTheAddress(t *testing.T) {
	e := newActors(t)
	for _, address := range []string{"keys.example.com:8443", "0.0.0.0:8443", "[::]:8443", ":8443"} {
		l := Listen{Address: address, CertFile: e.listen.CertFile, KeyFile: e.listen.KeyFile}
		if bad := e.server.Check(t.Context(), l); !slices.Equal(bad, []string{"listen"}) {
			t.Errorf("%s: the check says %v", address, bad)
		}
	}
}

// verifies: REQ-KEYS-314, REQ-KEYS-318
//
// A start needs store@ and a certificate that is valid now, and nothing else: policy, key@, the audit writer and the ProgramTrust
// may come later. There is no socket of exchange, session or entry in this test, and no address that is not its own.
func TestAStartNeedsTheBoundaryAndACertificate(t *testing.T) {
	e := newActors(t)
	port, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.listen.Address = port.Addr().String()
	if err := e.server.Run(t.Context(), e.listen); err == nil {
		t.Error("it serves on an address that is taken")
	}
	if err := port.Close(); err != nil {
		t.Fatal(err)
	}

	e.store.down(true)
	if err := e.server.Run(t.Context(), e.listen); err == nil || !strings.Contains(err.Error(), "the Boundary cannot be read") {
		t.Errorf("without store@: %v", err)
	}
	if bad := e.server.Check(t.Context(), e.listen); !slices.Equal(bad, []string{"boundary"}) {
		t.Errorf("without store@ the check says %v", bad)
	}
	e.store.down(false)

	good := e.listen
	for name, change := range map[string]func(string) Listen{
		"expired": func(dir string) Listen {
			_, c, k := certificate(t, dir, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
			return Listen{good.Address, c, k, true}
		},
		"not valid yet": func(dir string) Listen {
			_, c, k := certificate(t, dir, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour))
			return Listen{good.Address, c, k, true}
		},
		"another key": func(dir string) Listen {
			_, _, k := certificate(t, dir, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
			return Listen{good.Address, good.CertFile, k, true}
		},
		"no file": func(dir string) Listen {
			return Listen{good.Address, filepath.Join(dir, "none"), good.KeyFile, true}
		},
		"no address": func(string) Listen { return Listen{"", good.CertFile, good.KeyFile, true} },
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		l := change(shortDir(t))
		if err := e.server.Run(ctx, l); err == nil {
			t.Errorf("%s: it serves", name)
		}
		cancel()
		if name == "no address" {
			continue
		}
		if bad := e.server.Check(t.Context(), l); !slices.Equal(bad, []string{"tls_certificate"}) {
			t.Errorf("%s: the check says %v", name, bad)
		}
	}
	if bad := e.server.Check(t.Context(), good); len(bad) != 0 {
		t.Errorf("the check says %v", bad)
	}

	// The clusters, policy, key@ and the audit writer are away, and it starts and says what it waits for.
	for _, s := range []string{"policy", "key", "emit"} {
		if err := os.Remove(filepath.Join(e.dir, s)); err != nil {
			t.Fatal(err)
		}
	}
	e.store.set("program-trust", "default", nil)
	if bad := e.server.Check(t.Context(), good); !slices.Equal(bad, []string{"program_trust"}) {
		t.Errorf("without clusters the check says %v", bad)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- e.server.Run(ctx, good) }()
	c := e.as("photos/photos")
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if conn, err := net.Dial("tcp", good.Address); err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("it does not serve")
		}
	}
	_, err = open(c, item("photos.index", album, []byte("x")))
	told(t, err, connect.CodeUnavailable, "keys")
	e.store.set("program-trust", "default", testTrust())
	e.later(trustRetry)
	_, err = open(c, item("photos.index", album, []byte("x")))
	told(t, err, connect.CodeUnavailable, "policy")
	_, err = open(c, item("albums.root", album, []byte("x")))
	told(t, err, connect.CodeUnavailable, "record")
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run: %v", err)
	}
	// The connection above that came and went is a line of the journal with a limit, and not one of net/http's.
	if log := e.log.String(); !strings.Contains(log, "a connection failed") || strings.Contains(log, "TLS handshake error") {
		t.Errorf("the journal is %s", log)
	}
}

func TestAServerNeedsItsParts(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("a server of nothing")
	}
}
