package sessiond

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	integrationv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/integration/v2alpha1"
	sessionv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/type/v2alpha1"
	"github.com/opwerm/sluis/v2/kits/go/audit"
	"github.com/opwerm/sluis/v2/kits/go/store"
)

// A sign-in cookie is "<id>.<base64url envelope>". The id is the 26 characters randomID makes.
const cookieIDLen = 26

// Callback finishes a sign-in: the browser returns from the upstream with a code and the state session sent.
//
// The order matters (RFC 6749 section 10.12): the sign-in cookie must open, and the state must be the one sealed in
// it, before anything else is believed, so a callback that did not start in this browser is refused with the fixed
// page and neither the upstream nor the client hears of it. Then the upstream's code is exchanged through the
// adapter, which verifies the ID token and leaves the state check to session. The person is found or made by the
// upstream's subject claim and never by e-mail (0019). Policy decides whether this person may sign in to this
// client, and only then is anything written: nothing is created for a refused sign-in (0019 "Assigning a subject"). What
// follows the upstream's assertion is admit, which a sign-in with a passkey shares.
func (s *Service) Callback(ctx context.Context, req *connect.Request[sessionv2alpha1.CallbackRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	r := req.Msg
	now := s.now()
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	tenant := b.GetDefaultTenant()
	// Whatever happens, this cookie is spent: it is cleared on every answer, so a second callback with it finds none.
	// The client is the one the cookie names, when the cookie is ours: it was checked at authorize, and a state that is not the
	// one sent, with a cookie that is, is a signal about that client (a forged callback). With a cookie that is not ours no
	// client is known and the record names nobody.
	page := func(reason, clientID string) (*connect.Response[typev2alpha1.HttpReply], error) {
		logRefusal(actionSignin, "invalid_request", reason, "")
		var subject *audit.Subject
		if clientID != "" {
			subject = clientSubject(tenant, clientID)
		}
		if aerr := s.record(ctx, audited{action: actionSignin, tenant: tenant, subject: subject, reason: reason}); aerr != nil {
			return nil, aerr
		}
		return errorPage(ctx, clearCookie()), nil
	}

	pending, err := s.openPending(ctx, r.GetCookie(), now)
	switch {
	case errors.Is(err, errNotOurs):
		return page(reasonCookie, "")
	case err != nil:
		return nil, unavailable("key", err)
	}
	tenant = pending.GetTenant()
	// A sign-in that began as the registration of a passkey ends in the registration page, not in a code for a client.
	if pending.GetEnrol() {
		return s.enrolCallback(ctx, r, pending, b, now)
	}
	if !equal(r.GetState(), pending.GetUpstreamState()) {
		return page(reasonState, pending.GetClientId())
	}

	// The cookie and the state are ours; if the client's declaration no longer allows the request, the page is shown.
	cl, reason, err := s.pendingClient(ctx, pending)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		return page(reason, pending.GetClientId())
	}
	a := &admission{
		action: actionSignin, boundary: b, pending: pending, client: cl, now: now,
		who: clientSubject(tenant, cl.GetId()), spent: []*typev2alpha1.Header{clearCookie()},
	}
	deny := func(code, desc, reason string) (*connect.Response[typev2alpha1.HttpReply], error) {
		return s.deny(ctx, a, code, desc, reason, nil)
	}
	// The upstream says the sign-in failed or the person refused (RFC 6749 section 4.1.2.1): pass the refusal on.
	if r.GetError() != "" {
		code, silent := upstreamErrorCode(r.GetError(), pending.GetPrompt() == "none")
		if silent {
			// The reason is the code itself, one of the four: which of them the upstream sent is what an operator reads.
			return deny(code, "the person must take part", code)
		}
		return deny(code, "the upstream did not sign the person in", reasonUpstream)
	}
	if r.GetCode() == "" {
		return deny("invalid_request", "the upstream sent no code", reasonRequest)
	}

	up, err := s.opts.Config.Upstream(ctx, pending.GetUpstream())
	if err != nil {
		return nil, unavailable("upstream", err)
	}
	done, err := s.opts.Upstream.Complete(ctx, connect.NewRequest(&integrationv2alpha1.CompleteRequest{
		Upstream: up.GetName(), Code: r.GetCode(), RedirectUri: callbackURL(b.GetIssuer()),
		CodeVerifier: pending.GetUpstreamVerifier(), Nonce: pending.GetUpstreamNonce(), Iss: r.GetIss(),
	}))
	if err != nil {
		switch connect.CodeOf(err) {
		case connect.CodeUnavailable, connect.CodeDeadlineExceeded:
			return nil, unavailable("upstream", err)
		}
		return deny("access_denied", "the upstream did not sign the person in", reasonUpstream)
	}
	assertion := done.Msg.GetAssertion()
	if assertion.GetSubject() == "" || assertion.GetIssuer() == "" || assertion.GetSubjectClaim() == "" {
		return nil, internal("assertion", errors.New("empty"))
	}
	a.assure = assuranceOf(assertion)
	a.account = up.GetName() + "/" + assertion.GetSubject()
	if a.subject, err = randomID(); err != nil {
		return nil, internal("random", err)
	}
	a.person = func(ctx context.Context, grant []byte, create bool) (string, bool, error) {
		return s.linkPerson(ctx, tenant, a.subject, assertion, grant, now, create)
	}
	// The grant of a sign-in may create, and with passkeys on it may also update: the person's passkeys keep the time of this
	// sign-in (sawUpstream). A boundary with passkeys off asks for no more than it did without them.
	a.verbs = []string{"create"}
	passkeys := s.passkeysOn(ctx)
	if passkeys {
		a.verbs = append(a.verbs, "update")
	}
	a.settle = func(ctx context.Context, subject string, created bool, grant []byte) error {
		if passkeys && !created {
			s.sawUpstream(ctx, tenant, subject, a.account, grant, upstreamAuthenticatedAt(a.assure, now))
		}
		return nil
	}
	a.recorded = func(created bool) map[string]any { return map[string]any{"new_person": created} }
	return s.admit(ctx, a)
}

// authCodeKind is the address segment of the kind AuthCode.
const authCodeKind = "auth-code"

// openPending opens the sign-in cookie. errNotOurs says it is missing, malformed, altered, from another boundary or
// kind, or past its end; any other error is key@ failing.
func (s *Service) openPending(ctx context.Context, cookie string, now time.Time) (*sessionv2alpha1.PendingSignIn, error) {
	id, enc, ok := strings.Cut(cookie, ".")
	if !ok || len(id) != cookieIDLen || store.ValidateID(id) != nil {
		return nil, errNotOurs
	}
	envelope, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || len(envelope) == 0 {
		return nil, errNotOurs
	}
	p := &sessionv2alpha1.PendingSignIn{}
	if err := s.keys.openFlow(ctx, pendingKind, id, envelope, p); err != nil {
		return nil, err
	}
	if p.GetExpiresAt() == nil || !now.Before(p.GetExpiresAt().AsTime()) || p.GetTenant() == "" || p.GetUpstreamState() == "" {
		return nil, errNotOurs
	}
	return p, nil
}

// upstreamErrorCode is the error session reports to the client when the upstream reported one. The upstream's own
// code is not repeated: only a refusal by the person is told apart from the rest. The exception is a request for no
// interaction (prompt=none): the client asked precisely so that it would be told what the person must do, and the four
// errors of OpenID Connect Core section 3.1.2.6 are the answer it can read (silent is true for these).
func upstreamErrorCode(c string, promptNone bool) (code string, silent bool) {
	switch c {
	case "access_denied":
		return "access_denied", false
	case "temporarily_unavailable":
		return "temporarily_unavailable", false
	case reasonLoginRequired, reasonInteractionRequired, reasonConsentRequired, reasonAccountSelectionRequired:
		if promptNone {
			return c, true
		}
	}
	return "access_denied", false
}

// errNoPerson says the account has no person yet and the caller asked not to make one.
var errNoPerson = errors.New("sessiond: the account has no person")

// errPinContradicted says the upstream's configured subject claim is not the one its issuer's first link pinned.
var errPinContradicted = errors.New("sessiond: the subject claim contradicts the issuer's pin")

// pinOf reads the UpstreamPin of an issuer. It returns errPinContradicted when the pin names another claim than the
// assertion's, and pinned false when the issuer has no pin yet (its first link writes it).
func (s *Service) pinOf(ctx context.Context, tenant, id string, a *integrationv2alpha1.Assertion) (pinned bool, err error) {
	raw, err := s.sealed.get(ctx, "UpstreamPin", tenant, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, unavailable("store", err)
	}
	p := &sessionv2alpha1.UpstreamPin{}
	if err := proto.Unmarshal(raw, p); err != nil || p.GetIssuer() == "" || p.GetSubjectClaim() == "" {
		return false, internal("pin", errors.New("damaged"))
	}
	if p.GetIssuer() != a.GetIssuer() || p.GetSubjectClaim() != a.GetSubjectClaim() {
		return true, errPinContradicted
	}
	return true, nil
}

// linkPerson finds the person of the upstream account, or makes one. The account is the pair (issuer, subject claim
// value) and never an e-mail address (0019 "Linking an upstream account"). The issuer's UpstreamPin holds the claim
// its first link used: a sign-in whose configured claim differs is refused with errPinContradicted, never linked
// again (REQ-SUBJ-041). A new person and the link are written in one batch, with the pin when it is the issuer's
// first; every item is a create, so when two first sign-ins race, one batch wins and the other fails with already
// exists. The loser checks the pin again, reads the link and continues as the winner when the account was the same;
// when only the pin was taken, it makes its person and link without the pin. Two people never result.
func (s *Service) linkPerson(ctx context.Context, tenant, candidate string, a *integrationv2alpha1.Assertion, grant []byte, now time.Time, create bool) (subject string, created bool, err error) {
	pin, err := s.keys.pinID(ctx, a.GetIssuer())
	if err != nil {
		return "", false, unavailable("key", err)
	}
	id, err := s.keys.linkID(ctx, a.GetIssuer(), a.GetSubject())
	if err != nil {
		return "", false, unavailable("key", err)
	}
	read := func() (string, error) {
		env, err := s.sealed.get(ctx, "UpstreamLink", tenant, id)
		if err != nil {
			return "", err
		}
		l := &sessionv2alpha1.UpstreamLink{}
		if err := s.keys.openData(ctx, "upstream-link", tenant, id, env, l, grant); err != nil {
			return "", err
		}
		// The id leaves the claim name out, so a link made under another claim with the same value has the same id.
		// It is not this account: refused like a contradicted pin. This also closes the race in which another first
		// sign-in writes the pin and the link between this one's read of the pin and its read of the link.
		if l.GetIssuer() != a.GetIssuer() || l.GetSubjectClaim() != a.GetSubjectClaim() {
			return "", errPinContradicted
		}
		return l.GetSubject(), nil
	}
	// Two rounds at most: the second follows a lost race, after which the pin exists.
	for range 2 {
		pinned, err := s.pinOf(ctx, tenant, pin, a)
		if err != nil {
			return "", false, err
		}
		sub, err := read()
		switch {
		case err == nil:
			return s.checkSubject(sub)
		case errors.Is(err, errPinContradicted):
			return "", false, err
		case !errors.Is(err, store.ErrNotFound):
			return "", false, unavailable("store", err)
		}
		if !create {
			return "", false, errNoPerson
		}
		items := []newSealed{
			{kind: "Person", id: candidate, value: &sessionv2alpha1.Person{Subject: candidate, CreatedAt: timestamppb.New(now)}},
			{kind: "UpstreamLink", id: id, value: &sessionv2alpha1.UpstreamLink{Subject: candidate, Issuer: a.GetIssuer(), SubjectClaim: a.GetSubjectClaim()}},
		}
		if !pinned {
			items = append(items, newSealed{kind: "UpstreamPin", id: pin, plain: true,
				value: &sessionv2alpha1.UpstreamPin{Issuer: a.GetIssuer(), SubjectClaim: a.GetSubjectClaim()}})
		}
		err = s.sealed.createAll(ctx, tenant, grant, items...)
		switch {
		case err == nil:
			return candidate, true, nil
		case !errors.Is(err, store.ErrExists):
			return "", false, unavailable("store", err)
		}
	}
	return "", false, unavailable("store", errors.New("the link and the pin kept moving"))
}

// checkSubject refuses a link whose subject is not a valid id: the item is damaged, and a damaged item is not
// something to sign a person in with.
func (s *Service) checkSubject(sub string) (string, bool, error) {
	if store.ValidateID(sub) != nil || strings.Contains(sub, "/") {
		return "", false, internal("link", errors.New("subject"))
	}
	return sub, false, nil
}
