package sessiond

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/store"
)

// The device authorization grant (RFC 8628): a machine with no browser asks for two codes, a person types the short one on a
// page in a browser and approves, and the machine redeems the long one at the token endpoint. One DeviceCode item is the
// whole of it. Its id is a keyed hash of the user code, and the device code is "<id>.<secret>", as a refresh token is the sid
// and a secret, so the item is found from either code and holds neither.
//
// The page is device_page.go: it is the one caller of approveDevice and denyDevice.

// deviceGrantType is the grant_type of the redemption (RFC 8628 section 3.4).
const deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

const (
	// deviceCodeKind is the address segment of the kind DeviceCode, and deviceRequestAddr the address kind that the facts of
	// the request are sealed to. They are two, because the item holds two envelopes under one key: neither opens as the other.
	deviceCodeKind    = "device-code"
	deviceRequestAddr = "device-request"

	// deviceItemLife is how long the item lives in the store, the maximum of its kind (REQ-AUTHN-049), and deviceLife how long
	// the codes do. The codes end a minute earlier, so that a device that polls on is told expired_token and the end is
	// recorded: when the item has gone, its code cannot be told from one that never was.
	deviceItemLife = 10 * time.Minute
	deviceLife     = deviceItemLife - time.Minute

	// devicePollInterval is the interval a device is told to wait between two polls, and devicePollRaise what each poll that
	// comes too early adds to it (RFC 8628 section 3.5). A poll may be early by devicePollSlack: a device that polls by a timer
	// is a little early every time its request before was slow on the way.
	devicePollInterval = 5 * time.Second
	devicePollRaise    = 5 * time.Second
	devicePollSlack    = time.Second

	// deviceTries is how often a step reads the item again after another writer moved it, and how many user codes are tried
	// for one that is free.
	deviceTries = 5

	// maxUserAgent bounds the User-Agent header that is kept for the approval page.
	maxUserAgent = 256
)

// The states of a DeviceCode. A person's decision takes it out of pending, once; a redemption takes it from approved to
// used, once; and the first poll after the end takes it to expired.
const (
	devicePending  = "pending"
	deviceApproved = "approved"
	deviceDenied   = "denied"
	deviceUsed     = "used"
	deviceExpired  = "expired"
)

// deviceResponse is the answer to a device authorization request (RFC 8628 section 3.2). It leaves verification_uri_complete
// out: a link that holds the user code is what a remote phisher sends, and a person who types the code has looked at the
// device that shows it.
type deviceResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int64  `json:"expires_in"`
	Interval        int64  `json:"interval"`
}

// DeviceAuthorization serves the device authorization endpoint (RFC 8628 section 3.1). The client authenticates as at the
// token endpoint (tokenContext), and only one whose declaration turns the grant on is served (REQ-AUTHN-120).
func (s *Service) DeviceAuthorization(ctx context.Context, req *connect.Request[sessionv2alpha1.DeviceAuthorizationRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	r := req.Msg
	tc, done, err := s.tokenContext(ctx, &sessionv2alpha1.TokenRequest{
		ClientId: r.GetClientId(), ClientSecret: r.GetClientSecret(), Authorization: r.GetAuthorization(),
		ClientAssertionType: r.GetClientAssertionType(), ClientAssertion: r.GetClientAssertion(),
	}, actionDeviceIssue)
	if done != nil || err != nil {
		return done, err
	}
	clientSubj := clientSubject(tc.tenant, tc.client.GetId())
	if !tc.client.GetDeviceAuthorization() {
		return s.refuse(ctx, tc, clientSubj, nil, reasonDeviceOff, errUnauthorizedClient()), nil
	}
	scope, err := grantedScope(r.GetScope())
	switch {
	case errors.Is(err, errScopeUnknown):
		return s.refuse(ctx, tc, clientSubj, nil, reasonScope, errInvalidScope()), nil
	case err != nil:
		return s.refuse(ctx, tc, clientSubj, nil, reasonRequest, errInvalidScope()), nil
	}

	res, err := s.askedResource(ctx, r.GetResource())
	switch {
	case errors.Is(err, errResourceUndeclared):
		return s.refuse(ctx, tc, clientSubj, nil, reasonResource, errInvalidTarget()), nil
	case err != nil:
		return nil, err
	}

	userCode, deviceCode, err := s.newDevice(ctx, tc, scope, res.uri(), deviceRequestOf(r))
	if err != nil {
		return nil, err
	}
	// The codes leave session only when the audit has accepted the fact.
	if aerr := s.record(ctx, audited{action: tc.action, tenant: tc.tenant, subject: clientSubj, sluis: tc.facts(nil)}); aerr != nil {
		return nil, aerr
	}
	b, err := json.Marshal(deviceResponse{
		DeviceCode: deviceCode, UserCode: shownUserCode(userCode),
		VerificationURI: devicePageURL(tc.boundary),
		ExpiresIn:       int64(deviceLife / time.Second), Interval: int64(devicePollInterval / time.Second),
	})
	if err != nil {
		return nil, internal("device", err)
	}
	return reply(http.StatusOK, b, append([]*typev2alpha1.Header{header("Content-Type", "application/json")}, noStore()...)...), nil
}

// newDevice makes the two codes and creates their item. The create fails when the user code is in use, by any client, and
// another code is made then.
func (s *Service) newDevice(ctx context.Context, tc *tokenCtx, scope, resource string, from *sessionv2alpha1.DeviceRequest) (userCode, deviceCode string, err error) {
	secret, err := randomToken()
	if err != nil {
		return "", "", internal("random", err)
	}
	for range deviceTries {
		if userCode, err = newUserCode(); err != nil {
			return "", "", internal("random", err)
		}
		id, err := s.keys.deviceID(ctx, userCode)
		if err != nil {
			return "", "", unavailable("key", err)
		}
		sealed, err := s.keys.sealFlow(ctx, deviceRequestAddr, id, from)
		if err != nil {
			return "", "", unavailable("key", err)
		}
		_, err = s.devices.Create(ctx, "", id, &sessionv2alpha1.DeviceCode{
			ClientId: tc.client.GetId(), Scope: scope, Resource: resource, Tenant: tc.tenant, SecretHash: secretHash(secret), State: devicePending,
			CreatedAt: timestamppb.New(tc.now), IntervalSeconds: uint32(devicePollInterval / time.Second), SealedRequest: sealed,
		}, store.WithTTL(deviceItemLife))
		switch {
		case err == nil:
			return userCode, id + "." + secret, nil
		case !errors.Is(err, store.ErrExists):
			return "", "", unavailable("store", err)
		}
	}
	return "", "", unavailable("user_code", store.ErrExists)
}

// deviceRequestOf is what the approval page will show of the request, bounded: the address if it is one, and the printable
// ASCII of the user-agent. Both come from outside, and the page shows them to a person who decides by them.
func deviceRequestOf(r *sessionv2alpha1.DeviceAuthorizationRequest) *sessionv2alpha1.DeviceRequest {
	out := &sessionv2alpha1.DeviceRequest{}
	if a, err := netip.ParseAddr(r.GetAddress()); err == nil && a.Zone() == "" {
		out.Address = a.Unmap().String()
	}
	var ua strings.Builder
	for _, c := range []byte(r.GetUserAgent()) {
		if ua.Len() == maxUserAgent {
			break
		}
		if c >= 0x20 && c <= 0x7e {
			ua.WriteByte(c)
		}
	}
	out.UserAgent = ua.String()
	return out
}

// deviceGrant answers a poll of a device (RFC 8628 section 3.4 and 3.5). The secret and the client are checked before
// anything is said about the item or written to it, and an unknown code, a wrong secret and another client's code are one
// answer: a guess learns nothing and changes nothing.
func (s *Service) deviceGrant(ctx context.Context, r *sessionv2alpha1.TokenRequest) (*connect.Response[typev2alpha1.HttpReply], error) {
	tc, done, err := s.tokenContext(ctx, r, actionToken)
	if done != nil || err != nil {
		return done, err
	}
	clientSubj := clientSubject(tc.tenant, tc.client.GetId())
	// The setting may have been taken away since the codes were issued: fail closed.
	if !tc.client.GetDeviceAuthorization() {
		return s.refuse(ctx, tc, clientSubj, nil, reasonDeviceOff, errUnauthorizedClient()), nil
	}
	if !vschar(r.GetDeviceCode(), maxCredential, false) {
		return s.refuse(ctx, tc, clientSubj, nil, reasonRequest, errInvalidRequest()), nil
	}
	id, secret, ok := splitDeviceCode(r.GetDeviceCode())
	if !ok {
		return s.refuse(ctx, tc, clientSubj, nil, reasonCode, errInvalidGrant()), nil
	}
	h := secretHash(secret)
	for range deviceTries {
		it, err := s.devices.Get(ctx, "", id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return s.refuse(ctx, tc, clientSubj, nil, reasonCode, errInvalidGrant()), nil
		case err != nil:
			return nil, unavailable("store", err)
		}
		dc := it.Value
		if !hashEqual(h, dc.GetSecretHash()) || !equal(dc.GetClientId(), tc.client.GetId()) || !equal(dc.GetTenant(), tc.tenant) {
			return s.refuse(ctx, tc, clientSubj, nil, reasonCode, errInvalidGrant()), nil
		}
		if !sameResource(r.GetResource(), dc.GetResource()) {
			return s.refuse(ctx, tc, clientSubj, nil, reasonResource, errInvalidTarget()), nil
		}
		res, err := s.poll(ctx, tc, it)
		if !errors.Is(err, store.ErrVersion) {
			return res, err
		}
		// Another poll, or the person's decision, moved the item between the read and the write: read it again.
	}
	// Moved under every attempt: this device polls with many requests at once.
	return tokenError(errSlowDown()), nil
}

// poll answers a device that holds the item's secret. store.ErrVersion says that the item has moved since it was read.
//
// A poll that tells the device to go on writes no audit record of its own and no log line: it refuses nothing, and there is
// one every few seconds (entry records the request).
func (s *Service) poll(ctx context.Context, tc *tokenCtx, it store.Item[*sessionv2alpha1.DeviceCode]) (*connect.Response[typev2alpha1.HttpReply], error) {
	dc, clientSubj := it.Value, clientSubject(tc.tenant, tc.client.GetId())
	switch dc.GetState() {
	case deviceUsed:
		return s.reused(ctx, tc, dc.GetSubject(), dc.GetSessionId())
	case deviceDenied:
		return s.refuse(ctx, tc, clientSubj, nil, reasonDeviceDenied, errAccessDenied()), nil
	case deviceExpired:
		return s.refuse(ctx, tc, clientSubj, nil, reasonExpired, errExpiredToken()), nil
	}
	if deviceOver(tc.now, dc) {
		// The first poll that finds the end writes it into the item, so that the record of it is written once.
		dc.State = deviceExpired
		if err := s.updateDevice(ctx, tc.now, it); err != nil {
			return nil, err
		}
		_ = s.record(ctx, audited{action: actionDeviceExpire, tenant: tc.tenant, subject: clientSubj, reason: reasonExpired, sluis: tc.facts(nil)})
		return s.refuse(ctx, tc, clientSubj, nil, reasonExpired, errExpiredToken()), nil
	}
	if dc.GetState() == deviceApproved {
		return s.issue(ctx, tc, redemption{
			address: &typev2alpha1.Address{Kind: deviceCodeKind, Id: it.ID}, version: it.Version, ttl: deviceLeft(tc.now, dc),
			item: dc, acr: dc.Acr, browserSession: dc.GetBrowserSession(),
			over:  func(now time.Time) bool { return deviceOver(now, dc) },
			spend: func(sid string) { dc.State, dc.SessionId = deviceUsed, sid },
			// The item moved after this poll found it approved: another poll redeemed it meanwhile. This one came before the
			// code was used, so it is told to slow down and the item is not read again (REQ-SESS-082).
			replayed: func() (*connect.Response[typev2alpha1.HttpReply], error) {
				return s.refuse(ctx, tc, personSubject(tc.tenant, dc.GetSubject()), nil, reasonConcurrentPoll, errSlowDown()), nil
			},
			record: map[string]any{"grant_type": "device_code"},
		})
	}
	if dc.GetState() != devicePending {
		return nil, internal("device", errors.New("unknown state"))
	}
	early := pollEarly(tc.now, dc)
	dc.LastPollAt = timestamppb.New(tc.now)
	if early {
		dc.IntervalSeconds += uint32(devicePollRaise / time.Second)
	}
	if err := s.updateDevice(ctx, tc.now, it); err != nil {
		return nil, err
	}
	if early {
		return tokenError(errSlowDown()), nil
	}
	return tokenError(errAuthorizationPending()), nil
}

// updateDevice writes the changed value of an item back at the version it was read. store.ErrVersion says that it moved, and
// so does an item that has gone: read again, it is an unknown code.
func (s *Service) updateDevice(ctx context.Context, now time.Time, it store.Item[*sessionv2alpha1.DeviceCode]) error {
	_, err := s.devices.Update(ctx, "", it.ID, it.Value, it.Version, store.WithTTL(deviceLeft(now, it.Value)))
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrVersion), errors.Is(err, store.ErrNotFound):
		return store.ErrVersion
	}
	return unavailable("store", err)
}

// deviceOver says whether the life of the codes has ended. A creation that lies in the future is an end too: the clock went
// back by more than replicas may differ, and the age of the codes is not known any more.
func deviceOver(now time.Time, dc *sessionv2alpha1.DeviceCode) bool {
	age := now.Sub(dc.GetCreatedAt().AsTime())
	return age < -refreshSkew || age >= deviceLife
}

// deviceLeft is what is left of the item's life in the store: every write passes it, so that none makes the item live longer
// than it did (REQ-AUTHN-049). It is never less than a second, which the store needs, nor more than the kind allows.
func deviceLeft(now time.Time, dc *sessionv2alpha1.DeviceCode) time.Duration {
	left := deviceItemLife - now.Sub(dc.GetCreatedAt().AsTime())
	return min(max(left, time.Second), deviceItemLife)
}

// pollEarly says whether a poll comes before the interval has passed. The first one never does. Nor does one whose
// predecessor lies in the future by more than replicas may differ: the clock went back, and the device is not at fault.
func pollEarly(now time.Time, dc *sessionv2alpha1.DeviceCode) bool {
	if dc.GetLastPollAt() == nil {
		return false
	}
	since := now.Sub(dc.GetLastPollAt().AsTime())
	return since >= -refreshSkew && since < time.Duration(dc.GetIntervalSeconds())*time.Second-devicePollSlack
}

// deviceApproval is the sign-in that a person approves a device with, as the session of the browser holds it: what an AuthCode
// takes from a sign-in.
type deviceApproval struct {
	tenant          string // the tenant of the person: a code of another tenant is not decided
	subject         string
	accounts        []string
	authenticatedAt time.Time // when sluis accepted the sign-in; the absolute limit of the device's session counts from here
	assure          assurance
	browserSession  string // the BrowserSession the approval was made in; the device's chain names it
}

// errUserCode says that no device authorization waits for a decision under the user code: it is malformed, unknown, over or
// decided already. The person is told the same for all of them.
var errUserCode = errors.New("sessiond: no device authorization waits under this user code")

// approveDevice lets the device that shows the user code redeem its device code as the person of a. Policy is not asked here:
// it is asked at the redemption, as for an authorization code.
func (s *Service) approveDevice(ctx context.Context, typed string, a deviceApproval) error {
	return s.decideDevice(ctx, typed, actionDeviceApprove, a.tenant, a.subject, func(id string, dc *sessionv2alpha1.DeviceCode) error {
		// An approval is never written for a client whose sessions are not a person's own, whenever that changed.
		if ok, err := s.mayApprove(ctx, dc.GetClientId()); err != nil {
			return err
		} else if !ok {
			return errUserCode
		}
		facts, err := s.keys.sealFlow(ctx, deviceCodeKind, id, &sessionv2alpha1.SignInFacts{Accounts: a.accounts})
		if err != nil {
			return unavailable("key", err)
		}
		dc.State, dc.Subject, dc.SealedFacts, dc.BrowserSession = deviceApproved, a.subject, facts, a.browserSession
		dc.AuthenticatedAt = timestamppb.New(a.authenticatedAt)
		dc.Acr, dc.Amr, dc.AmrPresent = a.assure.acr, a.assure.amr, a.assure.amrPresent
		if a.assure.hasAuthTime {
			dc.AuthTime = timestamppb.New(a.assure.authTime)
		}
		return nil
	})
}

// denyDevice ends the device authorization of the user code: the device is answered access_denied.
func (s *Service) denyDevice(ctx context.Context, typed, tenant, subject string) error {
	return s.decideDevice(ctx, typed, actionDeviceDeny, tenant, subject, func(_ string, dc *sessionv2alpha1.DeviceCode) error {
		dc.State = deviceDenied
		return nil
	})
}

// decideDevice writes a person's decision into the item of the user code, by a conditional update, so that of two decisions
// one is made. errUserCode says there is nothing to decide.
func (s *Service) decideDevice(ctx context.Context, typed string, action audit.Action, tenant, subject string, change func(id string, dc *sessionv2alpha1.DeviceCode) error) error {
	code, ok := normalUserCode(typed)
	if !ok {
		return errUserCode
	}
	id, err := s.keys.deviceID(ctx, code)
	if err != nil {
		return unavailable("key", err)
	}
	for range deviceTries {
		it, err := s.devices.Get(ctx, "", id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return errUserCode
		case err != nil:
			return unavailable("store", err)
		}
		dc, now := it.Value, s.now()
		if dc.GetState() != devicePending || deviceOver(now, dc) || dc.GetTenant() != tenant {
			return errUserCode
		}
		if err := change(id, dc); err != nil {
			return err
		}
		switch err := s.updateDevice(ctx, now, it); {
		case errors.Is(err, store.ErrVersion):
			continue // the device polled in between
		case err != nil:
			return err
		}
		// An approval whose fact is not accepted fails, and the person sees that. The device can still redeem it, and only when
		// the fact of the redemption, which names the person, is accepted.
		return s.record(ctx, audited{
			action: action, tenant: dc.GetTenant(), subject: personSubject(dc.GetTenant(), subject),
			sluis: map[string]any{"client_id": dc.GetClientId()},
		})
	}
	return unavailable("store", store.ErrVersion)
}

// userCodeAlphabet is the 20 consonants of RFC 8628 section 6.1: no vowel, so that no code is a word, and no digit, so that
// none looks like a letter. A code of 8 of them has 34.5 bits.
const (
	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	userCodeLen      = 8
)

// newUserCode makes a user code in its normal form: 8 letters of the alphabet, each as likely as any other.
func newUserCode() (string, error) {
	out := make([]byte, 0, userCodeLen)
	for {
		b, err := randomBytes(2 * userCodeLen)
		if err != nil {
			return "", err
		}
		for _, r := range b {
			if c, ok := userCodeLetter(r); ok {
				if out = append(out, c); len(out) == userCodeLen {
					return string(out), nil
				}
			}
		}
	}
}

// userCodeLetter is the letter of a random byte. The bytes from 240, the largest multiple of 20 that a byte can count to, are
// left out: with them the first 16 letters would be more likely than the last four.
func userCodeLetter(r byte) (byte, bool) {
	const n = byte(len(userCodeAlphabet))
	if r >= 255/n*n {
		return 0, false
	}
	return userCodeAlphabet[r%n], true
}

// shownUserCode is a user code as the device shows it: XXXX-XXXX.
func shownUserCode(code string) string { return code[:userCodeLen/2] + "-" + code[userCodeLen/2:] }

// normalUserCode reads what a person typed for a user code: the case of a letter, a hyphen and a space do not matter (RFC 8628
// section 6.1). Anything else that is not a letter of the alphabet makes it no user code.
func normalUserCode(typed string) (string, bool) {
	code := make([]byte, 0, userCodeLen)
	for _, c := range []byte(typed) {
		if c == '-' || c == ' ' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if len(code) == userCodeLen || strings.IndexByte(userCodeAlphabet, c) < 0 {
			return "", false
		}
		code = append(code, c)
	}
	return string(code), len(code) == userCodeLen
}

// splitDeviceCode reads "<id>.<secret>": the 52-character id of the item and the 43-character secret.
func splitDeviceCode(code string) (id, secret string, ok bool) {
	id, secret, ok = strings.Cut(code, ".")
	if !ok || len(id) != 52 || len(secret) != 43 || strings.Contains(id, "/") || store.ValidateID(id) != nil {
		return "", "", false
	}
	return id, secret, true
}
