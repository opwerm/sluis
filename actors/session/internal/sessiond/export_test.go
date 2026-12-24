//go:build sluis_test

package sessiond

import (
	"context"

	sessionv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/session/v2alpha1"
)

// Reasons is the closed list of reasons for the tests of package sessiond_test.
var Reasons = reasons

// The steps of the passkey ceremonies, for the tests of package sessiond_test that check a ceremony apart from its page.

// Credentials the ceremonies return, as the tests read them.
type PasskeyRecord = sessionv2alpha1.StaffPasskey

var (
	ErrPasskeysOff    = errPasskeysOff
	ErrPasskeyReplay  = errPasskeyReplay
	ErrPasskeyClone   = errPasskeyClone
	ErrPasskeyTaken   = errPasskeyTaken
	ErrPasskeyBadID   = errPasskeyBadID
	ErrPasskeyExpired = errPasskeyExpired
	ErrPasskeyHeld    = errPasskeyHeld
	ErrPasskeyResp    = errPasskeyResponse
	ErrPasskeyUnknown = errPasskeyUnknown
)

func (s *Service) RegisterBegin(ctx context.Context, tenant, subject, account string, grant []byte) ([]byte, []byte, error) {
	return s.registerBegin(ctx, tenant, subject, account, grant, nil)
}

func (s *Service) RegisterFinish(ctx context.Context, tenant string, sealed, body, grant []byte) (*PasskeyRecord, error) {
	return s.registerFinish(ctx, tenant, sealed, body, grant)
}

// AssertBegin begins an assertion that is of no authorization request, for the tests of the ceremony alone.
func (s *Service) AssertBegin(ctx context.Context) ([]byte, []byte, error) {
	pk, err := s.opts.Config.Passkeys(ctx)
	if err != nil {
		return nil, nil, passkeysConfigError(err)
	}
	return s.assertBegin(ctx, pk, "")
}

// AssertFinish verifies the response and, as the sign-in does once policy has allowed it, writes the counter.
func (s *Service) AssertFinish(ctx context.Context, tenant string, sealed, body, grant []byte) (*PasskeyRecord, error) {
	pk, err := s.opts.Config.Passkeys(ctx)
	if err != nil {
		return nil, passkeysConfigError(err)
	}
	l, err := s.assertFinish(ctx, pk, tenant, "", sealed, body, s.now())
	if err != nil {
		return nil, err
	}
	if err := s.touchPasskey(ctx, tenant, grant, l); err != nil {
		return nil, err
	}
	return l.next, nil
}

// AMROfClass is the amr a passkey of the class adds to a token.
func AMROfClass(class string) []string { return amrOf(class) }

// PasskeyScript and PasskeySigninScript are the one inline script of the registration page and of the sign-in page.
const (
	PasskeyScript       = passkeyScript
	PasskeySigninScript = passkeySigninScript
)
