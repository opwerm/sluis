package main

import (
	"context"
	"path/filepath"
	"testing"

	"atoom.id/key/yubikeypiv"

	"sluis.id/kits/go/cli"
)

// seeOptions replaces the two calls that open a card and returns the options each one got: nothing is opened here. Which
// reader of several is connected to, and the refusal of none or of an unknown name, are the library's rules and its tests
// with fake readers hold them; a host outside the library cannot give it fake readers. What is the host's, and held
// here, is that the name reaches the library as it was given.
func seeOptions(t *testing.T) *[]yubikeypiv.Options {
	t.Helper()
	got := &[]yubikeypiv.Options{}
	oldRun, oldCheck := runDriver, checkCardFn
	runDriver = func(_ context.Context, opts yubikeypiv.Options, _ yubikeypiv.Host, _ yubikeypiv.AdminConfig) error {
		*got = append(*got, opts)
		return nil
	}
	checkCardFn = func(opts yubikeypiv.Options) error {
		*got = append(*got, opts)
		return nil
	}
	t.Cleanup(func() { runDriver, checkCardFn = oldRun, oldCheck })
	replaceHarden(t, noHarden)
	return got
}

// The driver's host serves the PIN release on a listener of its own, names the peers' keys from the config source and sets
// the rule that allows a release: without one of them the library refuses every release or does not start.
//
// verifies: REQ-KEYS-115
func TestServeTurnsThePinReleaseOnWithARuleAndAListener(t *testing.T) {
	seeOptions(t)
	var opts yubikeypiv.Options
	var host yubikeypiv.Host
	runDriver = func(_ context.Context, o yubikeypiv.Options, h yubikeypiv.Host, _ yubikeypiv.AdminConfig) error {
		opts, host = o, h
		return nil
	}
	base := t.TempDir()
	args := append([]string{"serve", "--environment", "development", "--node", "n",
		"--socket", filepath.Join(base, "s"), "--admin-socket", filepath.Join(base, "a")}, pinFlags(t)...)
	if code, _, stderr := run(t, args...); code != cli.ExitOK {
		t.Fatalf("exit %d; %s", code, stderr)
	}
	if opts.PeerKeys == nil || opts.Allow == nil || host.ServeRelease == nil {
		t.Fatalf("peer keys %t, allow %t, listener %t; want all three", opts.PeerKeys != nil, opts.Allow != nil, host.ServeRelease != nil)
	}
}

func TestTheReaderNameReachesTheLibraryInServeAndCheck(t *testing.T) {
	const name = "Example Reader [CCID] (0000) 01 00"
	for label, c := range map[string]struct {
		extra []string
		want  string
	}{
		"named":     {extra: []string{"--reader", name}, want: name},
		"not named": {},
		"empty":     {extra: []string{"--reader", ""}},
	} {
		t.Run(label, func(t *testing.T) {
			got := seeOptions(t)
			base := t.TempDir()
			serve := append([]string{"serve", "--environment", "development", "--node", "n",
				"--socket", filepath.Join(base, "s"), "--admin-socket", filepath.Join(base, "a")}, pinFlags(t)...)
			check := []string{"check", "--environment", "development"}
			for _, args := range [][]string{serve, check} {
				if code, _, stderr := run(t, append(args, c.extra...)...); code != cli.ExitOK {
					t.Fatalf("%s: exit %d; %s", args[0], code, stderr)
				}
			}
			if len(*got) != 2 {
				t.Fatalf("the library was called %d times, not 2", len(*got))
			}
			for _, o := range *got {
				if o.Reader != c.want {
					t.Errorf("the library got the reader %q, want %q", o.Reader, c.want)
				}
			}
		})
	}
}
