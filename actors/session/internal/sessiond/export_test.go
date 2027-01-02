//go:build sluis_test

package sessiond

import (
	"context"
	"net/http"
	"time"

	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	"sluis.id/kits/go/rpc"
)

// Reasons is the closed list of reasons for the tests of package sessiond_test.
var Reasons = reasons

// ServeAdmin serves the admin socket, to the peers that allow takes. The tests run as an ordinary user, which stands for root.
// A nil allow keeps the rule that the service was made with.
func (s *Service) ServeAdmin(ctx context.Context, allow func(uid uint32) bool) error {
	if allow != nil {
		s.adminAllow = allow
	}
	return s.serveAdmin(ctx)
}

// ServeWith is Serve under the test's own configuration of the listener: the uid of a test is no uid of the registry, and Serve
// would end at that before anything else.
func (s *Service) ServeWith(ctx context.Context, cfg rpc.ServerConfig) error {
	return s.serve(ctx, cfg)
}

// Signings says how many signings of refreshes run or are kept, how many callers wait for them and how many run with none.
func (s *Service) Signings() (held, waiting, abandoned int) {
	g := s.signings
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, e := range g.m {
		waiting += e.waiters
	}
	return len(g.m), waiting, g.abandoned
}

// SetSigningLimits sets how long a signing may take and how long a kept result stays, before the service is used.
func (s *Service) SetSigningLimits(took, keep time.Duration) {
	s.signings.time, s.signings.keep = took, keep
}

// StopSignings is what Serve does at its end.
func (s *Service) StopSignings() { s.signings.stop() }

// Handlers is every service of the socket of the contract.
func (s *Service) Handlers(cfg rpc.ServerConfig) []rpc.Handler { return s.handlers(cfg) }

// AdminHandler is what the admin socket serves, without the socket that says who the peer is.
func (s *Service) AdminHandler() http.Handler { return s.adminHandler() }

// The steps of the passkey ceremonies, for the tests of package sessiond_test that check a ceremony apart from its page.

// Credentials the ceremonies return, as the tests read them.
type PasskeyRecord = sessionv2alpha1.StaffPasskey

var (
	ErrPasskeysOff    = errPasskeysOff
	ErrPasskeyReplay  = errPasskeyReplay
	ErrPasskeyClone   = errPasskeyClone
	ErrPasskeyTaken   = errPasskeyTaken
	ErrPasskeyLimit   = errPasskeyLimit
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

// The decision on a device authorization, for the tests of package sessiond_test that check the grant apart from the page.
var ErrUserCode = errUserCode

// DeviceApproval is the sign-in of a person who approves, as the session of the browser will hold it.
type DeviceApproval struct {
	Subject         string
	Accounts        []string
	AuthenticatedAt time.Time
	ACR             *string
	AMR             []string
	AuthTime        time.Time
}

func (s *Service) ApproveDevice(ctx context.Context, typed string, a DeviceApproval) error {
	return s.approveDevice(ctx, typed, deviceApproval{
		tenant: "acme", subject: a.Subject, accounts: a.Accounts, authenticatedAt: a.AuthenticatedAt,
		assure: assurance{acr: a.ACR, amr: a.AMR, amrPresent: a.AMR != nil, authTime: a.AuthTime, hasAuthTime: !a.AuthTime.IsZero()},
	})
}

func (s *Service) DenyDevice(ctx context.Context, typed, subject string) error {
	return s.denyDevice(ctx, typed, "acme", subject)
}

// DeliverLogouts is one round of the sender loop, and waits for the attempts it started.
func (s *Service) DeliverLogouts(ctx context.Context) {
	s.dispatchLogouts(ctx)
	s.out.wg.Wait()
}

// DispatchLogouts is one round of the sender loop that waits for nothing; LogoutsSent waits for what it started.
func (s *Service) DispatchLogouts(ctx context.Context) { s.dispatchLogouts(ctx) }

// LogoutsSent waits for the attempts in flight.
func (s *Service) LogoutsSent() { s.out.wg.Wait() }

// PasskeyScript and PasskeySigninScript are the one inline script of the registration page and of the sign-in page.
const (
	PasskeyScript       = passkeyScript
	PasskeySigninScript = passkeySigninScript
)
