package sessiond

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/store"
)

// errStepUpNeeded says that policy refused the authentication of a browser session and named the one it wants (@step_up).
var errStepUpNeeded = errors.New("sessiond: policy asks for another authentication")

// admission is a person who has authenticated, on the way to a code for the client that asked. The three ways in fill it, the
// callback of the upstream (Callback), the assertion of a passkey (PasskeySignIn) and the session of a returning browser
// (Authorize), and admit is the one place that holds the authentication to what the client asked, asks policy, and writes the code.
type admission struct {
	action   audit.Action
	boundary *configv2alpha1.Boundary
	pending  *sessionv2alpha1.PendingSignIn
	client   *configv2alpha1.InstallationClient
	now      time.Time

	// who is whom a refusal is recorded about: the client while the person is not known, and the person once they are.
	who *audit.Subject
	// spent are the headers of every answer to the client: they clear the cookies of this sign-in.
	spent []*typev2alpha1.Header

	// The authentication: what it assures, the account policy decides on ("<upstream>/<subject claim value>"), and the subject
	// policy decides about, which is a candidate while the person is not known.
	assure           assurance
	account, subject string
	// verbs are the store verbs that the grant of the decision must allow.
	verbs []string
	// person is the person of the account, under the grant. create says whether one may be made. errNoPerson says there is none,
	// and errPinContradicted that the upstream's subject claim is not the pinned one.
	person func(ctx context.Context, grant []byte, create bool) (subject string, created bool, err error)
	// settle writes what the authentication changed, under the grant, before the code is made. An error of it ends the sign-in
	// and is returned as it is.
	settle func(ctx context.Context, subject string, created bool, grant []byte) error
	// session is the browser session that the code is made under, and its start, with the headers that name it in the cookie. It
	// runs under the grant, after settle: nothing keeps a session of a person who is refused.
	session func(ctx context.Context, subject string, grant []byte) (id string, started time.Time, h []*typev2alpha1.Header, err error)
	// returning says that the authentication is the one a browser session holds, so the person has not been asked anything yet: a
	// policy that asks for a stronger or a fresher one is errStepUpNeeded, and the caller sends the person to the upstream.
	returning bool
	// refused is what the audit record of a refusal adds.
	refused map[string]any
	// recorded is what the audit record of a success adds.
	recorded func(created bool) map[string]any
	// extra are headers of a success, after spent.
	extra []*typev2alpha1.Header
}

// pendingClient reads the client a pending sign-in is for and holds it to the request again. The pending sign-in is ours, so the
// redirect_uri inside is the one the client registered at authorize; the client may have been changed since. A reason that is not
// empty says the declaration no longer allows the request, and the browser gets a page and is not redirected.
func (s *Service) pendingClient(ctx context.Context, pending *sessionv2alpha1.PendingSignIn) (cl *configv2alpha1.InstallationClient, reason string, err error) {
	cl, err = s.opts.Config.Client(ctx, pending.GetClientId())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, reasonClient, nil
	case err != nil:
		return nil, "", unavailable("client", err)
	}
	// A client may have become an agent since the sign-in began, or stopped being one.
	if !fitsSignIn(cl, pending.GetAgent()) {
		return nil, reasonSessionClass, nil
	}
	// The sign-in of the device page answers no client, so it has no redirect_uri and no PKCE of a client: it is held to the
	// operator's pin, which may have changed since.
	if pending.GetDevicePage() {
		b, err := s.opts.Config.Boundary(ctx)
		if err != nil {
			return nil, "", unavailable("boundary", err)
		}
		if k := cl.GetKind(); (k != kindPublic && k != kindConfidential) || cl.GetId() != b.GetDeviceVerificationClient() {
			return nil, reasonClient, nil
		}
		return cl, "", nil
	}
	if k := cl.GetKind(); (k != kindPublic && k != kindConfidential) || !clientRedirectRegistered(cl, pending.GetRedirectUri()) {
		return nil, reasonRedirectURI, nil
	}
	// A sign-in that began without PKCE was held by the nonce; it goes on only while the client is still set to it.
	// An agent gets no ID token, so no nonce could bind its code.
	if pending.GetCodeChallenge() == "" && (pending.GetAgent() || !takesNonce(cl)) {
		return nil, reasonPKCE, nil
	}
	return cl, "", nil
}

// deny sends the client an error (RFC 6749 section 4.1.2.1) at the redirect_uri of the pending sign-in, and records the reason.
func (s *Service) deny(ctx context.Context, a *admission, code, desc, reason string, pol *verdict) (*connect.Response[typev2alpha1.HttpReply], error) {
	logRefusal(a.action, code, reason, a.client.GetId())
	p := a.pending
	// The sign-in of the device page has no client to tell: the browser gets the page's own refusal.
	out := deviceRefusedPage(ctx, a.spent...)
	if !p.GetDevicePage() {
		var err error
		out, err = clientRedirect(p.GetResponseMode(), p.GetRedirectUri(), p.GetState(), a.boundary.GetIssuer(), url.Values{"error": {code}, "error_description": {desc}}, a.spent...)
		if err != nil {
			return nil, internal("redirect", err)
		}
	}
	rec := audited{action: a.action, tenant: p.GetTenant(), subject: a.who, reason: reason, sluis: a.refused}
	if pol != nil {
		rec.policy = pol.ref()
	}
	if aerr := s.record(ctx, rec); aerr != nil {
		return nil, aerr
	}
	return out, nil
}

// admit decides about a person who has authenticated and answers the client: with a code, or with the error that says what
// was not met. An agent client gets the consent page in place of the code (consent.go). The order matters: what the client
// asked of the authentication first, then policy, and only then is anything written, so nothing is created for a refused
// sign-in (0019 "Assigning a subject").
func (s *Service) admit(ctx context.Context, a *admission) (reply *connect.Response[typev2alpha1.HttpReply], failed error) {
	pending, assure, now, tenant := a.pending, a.assure, a.now, a.pending.GetTenant()
	// Every way in has refused a client of another class already. This is the one place that writes a code, so it asks again.
	agent := pending.GetAgent()
	if !fitsSignIn(a.client, agent) {
		return s.deny(ctx, a, "unauthorized_client", "the client may not sign a person in", reasonSessionClass, nil)
	}
	// acr_values (RFC 9470, REQ-AUTHN-009): the authentication must be one of the classes the client asked for, or the
	// client is told that nothing met them. It is never answered with a lower class passed off as met, and nothing is
	// written for it: it is decided before policy and before a person is linked.
	if v := pending.GetAcrValues(); v != "" && !acrMet(v, assure) {
		return s.deny(ctx, a, "unmet_authentication_requirements", "the authentication does not meet the requested acr_values", reasonACR, nil)
	}
	// max_age (OpenID Connect Core section 3.1.2.1): the authentication must be no older than the client asked, and the
	// upstream must say when it happened; an upstream that sends no auth_time cannot show it, so it is refused. This
	// is also what makes auth_time reach the ID token whenever a client asked for max_age.
	if m := pending.MaxAge; m != nil && *m > 0 {
		if age, ok := assure.authAge(now); !ok || age > *m {
			return s.deny(ctx, a, "login_required", "a fresher authentication is needed", reasonMaxAge, nil)
		}
	}
	// prompt=login and max_age=0 ask for an authentication that happened because of this request (OpenID Connect Core
	// section 3.1.2.1). The upstream was asked to authenticate the person again; an upstream that answered from its
	// single sign-on session instead is held to it here, by the time of the authentication it reports. The assertion of a
	// passkey is made for this request, so it meets both.
	if pending.GetPrompt() == "login" || (pending.MaxAge != nil && *pending.MaxAge == 0) {
		if !assure.authenticatedSince(pending.GetCreatedAt().AsTime(), now, freshSkew) {
			return s.deny(ctx, a, "login_required", "a fresher authentication is needed", reasonFresh, nil)
		}
	}

	// The device page takes a second factor, and nothing is kept of a sign-in without one.
	if pending.GetDevicePage() && !hasMFA(assure) {
		return s.deny(ctx, a, "access_denied", "a second factor is needed", reasonStepUp, nil)
	}
	// An agent is allowed only to a person whose upstream declares how sluis learns that they have left (0100,
	// REQ-SESS-040). It is the upstream of the account of this authentication, whichever way the person came in. It comes
	// before the factors, because no passkey would change it.
	if agent {
		declared, err := s.leaversDeclared(ctx, a.account)
		if err != nil {
			return nil, err
		}
		if !declared {
			return s.deny(ctx, a, "access_denied", "the person may not allow an agent", reasonLeavers, nil)
		}
	}
	// So does allowing an agent (0100). The person is told on a page and not sent to the upstream again, which answered
	// with one factor.
	if agent && !hasMFA(assure) {
		return s.needsPasskeyPage(ctx, a)
	}

	// A resource the sign-in asked for must still be declared (it was at /authorize).
	var res *declaredResource
	if uri := pending.GetResource(); uri != "" {
		var err error
		res, err = s.resourceOf(ctx, uri)
		switch {
		case errors.Is(err, errResourceUndeclared):
			return s.deny(ctx, a, "invalid_target", "the resource is not one declared resource", reasonResource, nil)
		case err != nil:
			return nil, err
		}
	}
	// An agent gets a token of a resource that takes agents and of nothing else (0097).
	if agent && (res == nil || !res.resource.GetAgents()) {
		return s.deny(ctx, a, "invalid_target", "the resource is not one declared resource", reasonResource, nil)
	}

	// The decision is the sign-in's admission: may a person with this account have a token for this client, with how
	// they just authenticated. Its grant (about a minute) lets session open the link and write what follows. The
	// subject is the person's own when they are known, and at the callback a candidate, the one a new person will get:
	// policy decides on the account and the client, so the answer is the same for either, but the record of this
	// decision names the candidate; the token endpoint decides again with the person's own subject.
	q := question{
		tenant: tenant, subject: a.subject, accounts: []string{a.account}, state: stateLive,
		client: a.client, assure: assure, now: now, verbs: a.verbs, ops: []string{"seal", "open"},
	}
	v, err := s.decide(ctx, q)
	if err != nil {
		return nil, unavailable("policy", err)
	}
	if !v.allow && a.returning && len(v.stepUp) > 0 {
		return nil, errStepUpNeeded
	}
	if !v.allow {
		return s.deny(ctx, a, "access_denied", "the person may not sign in to this client", reasonDenied, &v)
	}
	// The resource is a second gate, with the policy of the client behind it. A refusal says the same as for the client;
	// only the record and the log name the resource.
	if res != nil {
		rv, err := s.decideResource(ctx, q, res)
		if err != nil {
			return nil, unavailable("policy", err)
		}
		if !rv.allow && a.returning && len(rv.stepUp) > 0 {
			return nil, errStepUpNeeded
		}
		if !rv.allow {
			return s.deny(ctx, a, "access_denied", "the person may not sign in to this client", reasonResourceDenied, &rv)
		}
	}
	// An agent is offered what it asked for and the person holds. A person who holds none of it is refused, before
	// anything is written.
	var offered []*configv2alpha1.ResourceScope
	if agent {
		if offered, err = s.heldScopes(ctx, q, res, strings.Fields(pending.GetScope())); err != nil {
			return nil, err
		}
		if len(offered) == 0 {
			return s.deny(ctx, a, "access_denied", "the person may not allow any of the scopes", reasonScope, &v)
		}
	}

	// The client's id_token_hint names a person: the sign-in must be that person's, and nothing is written for another. The
	// person is read without making one (a person who is new to sluis is not the hint's), and the sub is made as a token's is.
	if want := pending.GetHintSubject(); want != "" {
		known, _, err := a.person(ctx, v.grant, false)
		switch {
		case errors.Is(err, errNoPerson):
			return s.deny(ctx, a, "login_required", "the person is not the one the hint names", reasonHint, &v)
		case errors.Is(err, errPinContradicted):
			return s.deny(ctx, a, "access_denied", "the person may not sign in", reasonPin, &v)
		case err != nil:
			return nil, err
		}
		if !equal(known, want) {
			return s.deny(ctx, a, "login_required", "the person is not the one the hint names", reasonHint, &v)
		}
	}

	subject, created, err := a.person(ctx, v.grant, true)
	if errors.Is(err, errPinContradicted) {
		return s.deny(ctx, a, "access_denied", "the person may not sign in", reasonPin, &v)
	}
	if err != nil {
		return nil, err
	}
	// A person that this sign-in made stays, whatever fails after: a step that fails then has its record, or nothing of
	// session would say that the person was made.
	if created {
		defer func() {
			if failed == nil {
				return
			}
			// record returns nothing for a failed step: its fact is best effort.
			_ = s.record(ctx, audited{action: a.action, tenant: tenant, subject: personSubject(tenant, subject), policy: v.ref(), reason: reasonIncomplete, sluis: a.recorded(created)})
		}()
	}
	hold, err := s.sealed.held(ctx, tenant, subject)
	if err != nil {
		return nil, unavailable("store", err)
	}
	if hold {
		return s.deny(ctx, a, "access_denied", "the person may not sign in", reasonHeld, &v)
	}
	if err := a.settle(ctx, subject, created, v.grant); err != nil {
		return nil, err
	}
	session, started, kept, err := a.session(ctx, subject, v.grant)
	if err != nil {
		return nil, err
	}

	// The sign-in of the device page ends on the page, with the session and no code.
	if pending.GetDevicePage() {
		out := redirect(devicePageURL(a.boundary), slices.Concat(a.spent, a.extra, kept)...)
		if aerr := s.record(ctx, audited{action: a.action, tenant: tenant, subject: personSubject(tenant, subject), policy: v.ref(), sluis: a.recorded(created)}); aerr != nil {
			return nil, aerr
		}
		return out, nil
	}

	// The sign-in of an agent client ends on the consent page, with the session and no code.
	if agent {
		if aerr := s.record(ctx, audited{action: a.action, tenant: tenant, subject: personSubject(tenant, subject), policy: v.ref(), sluis: a.recorded(created)}); aerr != nil {
			return nil, aerr
		}
		return s.showConsent(ctx, a, consentShown{resource: res, offered: offered, subject: subject, session: session, policy: v.ref()},
			slices.Concat(a.spent, a.extra, kept))
	}

	// The code is a secret the client holds: the item is found by its hash. The facts policy will need again at the
	// token endpoint are sealed into it. It counts from the start of the browser session, so no chain outlives the session's limit.
	code, err := randomToken()
	if err != nil {
		return nil, internal("random", err)
	}
	id := secretID(code)
	facts, err := s.keys.sealFlow(ctx, authCodeKind, id, &sessionv2alpha1.SignInFacts{Accounts: []string{a.account}})
	if err != nil {
		return nil, unavailable("key", err)
	}
	item := &sessionv2alpha1.AuthCode{
		ClientId: a.client.GetId(), RedirectUri: pending.GetRedirectUri(), Scope: pending.GetScope(), Nonce: pending.GetNonce(),
		CodeChallenge: pending.GetCodeChallenge(), Subject: subject, AuthenticatedAt: timestamppb.New(started),
		Acr: assure.acr, Amr: assure.amr, AmrPresent: assure.amrPresent, SealedFacts: facts, BrowserSession: session,
		Resource: pending.GetResource(),
	}
	if assure.hasAuthTime {
		item.AuthTime = timestamppb.New(assure.authTime)
	}
	if _, err := s.codes.Create(ctx, tenant, id, item, store.WithGrant(v.grant)); err != nil {
		return nil, unavailable("store", err)
	}
	hs := slices.Concat(a.spent, a.extra, kept)
	out, err := clientRedirect(pending.GetResponseMode(), pending.GetRedirectUri(), pending.GetState(), a.boundary.GetIssuer(), url.Values{"code": {code}}, hs...)
	if err != nil {
		return nil, internal("redirect", err)
	}
	if aerr := s.record(ctx, audited{action: a.action, tenant: tenant, subject: personSubject(tenant, subject), policy: v.ref(), sluis: a.recorded(created)}); aerr != nil {
		return nil, aerr
	}
	return out, nil
}
