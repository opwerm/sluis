package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/opwerm/sluis/v2/kits/go/cli"
)

type logoutFlags struct {
	issuer   string
	secretFd int
	local    bool
}

func (a *app) logoutCommand() command {
	var f logoutFlags
	return command{
		name: "logout",
		flags: func(set *flag.FlagSet) {
			set.StringVar(&f.issuer, "issuer", "", "the issuer URL; from the cache when only one is signed in")
			set.IntVar(&f.secretFd, "secret-fd", -1, "read the client secret from this descriptor")
			set.BoolVar(&f.local, "local", false, "remove the tokens from the cache only; the session at the issuer stays open")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) > 0 {
				return cli.Usage(errors.New("logout takes no argument"))
			}
			return a.logout(ctx, f, res)
		},
	}
}

// logout ends the session of a sign-in at its issuer and then removes its tokens from the cache. The order matters: the
// refresh token is what ends the session (RFC 7009), so the file goes only after the issuer has taken it. When the
// issuer does not, the file stays, and the command fails, so that a session never stays open unnoticed; --local removes
// the file without asking the issuer. No sign-in in the cache is the state the command is asked for, and no error.
func (a *app) logout(ctx context.Context, f logoutFlags, res *result) error {
	secret, err := a.readSecret(f.secretFd)
	if err != nil {
		return err
	}
	path, err := a.findSet(f.issuer)
	if isNotSignedIn(err) {
		return notSignedIn(f.issuer, res)
	}
	if err != nil {
		return err
	}
	// The lock keeps a refresh from rotating the token while it is revoked, or from writing the file again afterwards.
	unlock, err := a.lockSignIn(ctx, path)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return notSignedIn(f.issuer, res)
	}
	if f.local {
		// The file is not read, so that one the checks of readSet refuse can be removed.
		if err := removeSet(path); err != nil {
			return err
		}
		res.Logout = &logoutOut{Issuer: f.issuer, Removed: true}
		res.Text = "removed the tokens from the cache; the session at the issuer stays open until it expires"
		return nil
	}
	set, err := readSet(path)
	if err != nil {
		return err
	}
	revoked := false
	if set.RefreshToken != "" {
		if err := a.revokeSet(ctx, set, secret); err != nil {
			return err
		}
		revoked = true
	}
	if err := removeSet(path); err != nil {
		return err
	}
	res.Logout = &logoutOut{Issuer: set.Issuer, Revoked: revoked, Removed: true}
	if revoked {
		res.Text = "signed out at " + set.Issuer
	} else {
		res.Text = fmt.Sprintf("removed the tokens of %s; it gave no refresh token, so there was no session to end", set.Issuer)
	}
	// A signed token is checked by its signature and expiry alone where it is used, so signing out does not recall it.
	if until := set.lastExpiry(); until.After(a.now()) {
		res.Text += "; an access token that was already handed out stays valid until " + until.UTC().Format(time.RFC3339)
	}
	return nil
}

// notSignedIn is the result of a logout with nothing to end.
func notSignedIn(issuer string, res *result) error {
	res.Logout = &logoutOut{Issuer: issuer}
	res.Text = "not signed in: the cache holds no tokens"
	if issuer != "" {
		res.Text += " of " + issuer
	}
	return nil
}

// revokeSet sends the refresh token to the issuer's revocation endpoint (RFC 7009 section 2.1). The endpoint comes from
// the metadata, so the token goes only to an address that the issuer itself names.
func (a *app) revokeSet(ctx context.Context, set *tokenSet, secret string) error {
	prov, err := discover(ctx, a.hc, set.Issuer)
	if err != nil {
		return err
	}
	if _, err := checkEndpoint(prov.RevocationEndpoint); err != nil {
		return refused("discovery.revocation_endpoint")
	}
	c := &client{hc: a.hc, id: set.ClientID, secret: secret, endpoint: prov.RevocationEndpoint}
	if _, err := c.send(ctx, "revocation endpoint", url.Values{"token": {set.RefreshToken}, "token_type_hint": {"refresh_token"}}); err != nil {
		return tokenError(err, "logout.revoke")
	}
	return nil
}

// lastExpiry is when the last access token of the set expires, the exchanged ones included.
func (s *tokenSet) lastExpiry() time.Time {
	last := s.ExpiresAt
	for _, e := range s.Exchanged {
		if e.ExpiresAt.After(last) {
			last = e.ExpiresAt
		}
	}
	return last
}

// removeSet deletes a cache file. One that is already gone is what was asked for.
func removeSet(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("token cache: cannot remove %s", filepath.Base(path))
	}
	return nil
}

// isNotSignedIn is true for the refusal of a cache that holds no sign-in.
func isNotSignedIn(err error) bool {
	var r *refusal
	return errors.As(err, &r) && len(r.reasons) == 1 && r.reasons[0] == "cache.login"
}
