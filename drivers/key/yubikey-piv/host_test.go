package main

import (
	"os"
	"regexp"
	"strconv"
	"testing"

	"atoom.id/key/gen/atoom/key/pinrelease/v1alpha1/pinreleasev1alpha1connect"
	"atoom.id/key/yubikeypiv"

	"sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/rpc"
)

// Only the owner of the card driver, key, may call it, and the socket is for the driver's user alone.
func TestTheKeySocketIsOwnerOnly(t *testing.T) {
	cfg := keyServerConfig("test", "/run/x.sock")
	if cfg.Mode != 0o600 || cfg.Actor != name || cfg.Boundary != "test" {
		t.Fatalf("config = %+v", cfg)
	}
	if owner() != "key" {
		t.Fatalf("the owner of %s is %q, want key", name, owner())
	}
	if !cfg.Allow(rpc.Peer{Name: "key"}, "/atoom.key.v1alpha1.KeyStoreService/Sign") {
		t.Error("the owner was refused")
	}
	if cfg.Allow(rpc.Peer{Name: "session"}, "/atoom.key.v1alpha1.KeyStoreService/Sign") {
		t.Error("another actor was allowed")
	}
}

// The socket of the PIN release is beside the key-store socket, with the same owner, group, mode and peer check: only key@.
//
// verifies: REQ-KEYS-115
func TestThePinReleaseSocketHasTheRulesOfTheKeySocket(t *testing.T) {
	key := keyServerConfig("test", "/run/d/key-store.sock")
	release := releaseServerConfig(key)
	if release.Socket != "/run/d/"+pinrelease.ReleaseSocketName || key.Socket != "/run/d/key-store.sock" {
		t.Fatalf("sockets %q and %q", release.Socket, key.Socket)
	}
	if release.Mode != key.Mode || release.Actor != key.Actor || release.Boundary != key.Boundary || release.GID != key.GID {
		t.Fatalf("release = %+v, key = %+v", release, key)
	}
	procedure := pinreleasev1alpha1connect.PinReleaseServiceSealProcedure
	if !release.Allow(rpc.Peer{Name: "key"}, procedure) {
		t.Error("the owner was refused")
	}
	if release.Allow(rpc.Peer{Name: "session"}, procedure) {
		t.Error("another actor was allowed")
	}
}

// Only root delivers the PIN on the admin socket.
func TestTheAdminSocketIsRootOnly(t *testing.T) {
	if !adminAllowed(0) {
		t.Error("root was refused")
	}
	for _, uid := range []uint32{1, 1000, 65534, 1<<32 - 1} {
		if adminAllowed(uid) {
			t.Errorf("uid %d was allowed", uid)
		}
	}
}

// The driver admits as many RSA signatures by default as key@'s bucket for the purpose lets through at once (its burst), so a burst that
// key@ allows is signed and not refused as busy. The two trees may not import each other, so the test reads the constant of key@ from
// its source and holds the driver's default to it; a change of one without the other fails here.
//
// verifies: REQ-KEYS-276
func TestTheDriversRSAPlacesAreTheBurstOfKeysBucket(t *testing.T) {
	src, err := os.ReadFile("../../../actors/key/internal/keyd/rsalimit.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*cardRSABurst\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*$`).FindSubmatch(src)
	if m == nil {
		t.Fatal("cardRSABurst is not a constant of rsalimit.go that this test can read")
	}
	burst, err := strconv.ParseFloat(string(m[1]), 64)
	if err != nil {
		t.Fatal(err)
	}
	if float64(yubikeypiv.RSAQueueDefault) != burst {
		t.Fatalf("the driver admits %d RSA signatures by default and key@'s bucket has a burst of %v: they are one number", yubikeypiv.RSAQueueDefault, burst)
	}
}
