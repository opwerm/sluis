package sessiond

import (
	"context"
	"errors"
	"html"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
)

// The sign-in with a passkey (0017 "Passkeys").
//
//  1. GET /authorize (Authorize) checks the request and, when the browser has no session that answers it, begins the upstream
//     sign-in as for everyone. When passkeyOffered says so,
//     the browser gets a page in place of the redirect: a button for the passkey, and a link to where the redirect would have gone.
//     The pending sign-in is in the sign-in cookie as always, and the ceremony cookie holds the ceremony, which names it.
//  2. POST /passkeys/signin (PasskeySignIn) takes the browser's answer, verifies it and goes on with the pending sign-in where the
//     callback would have: the person is admitted by the same code (admit), and the client gets its code or its error.
//
// The person who takes the link is in the ordinary sign-in, and the callback does not know that there was a page.

// passkeyOffered says whether /authorize shows the page, and gives the passkey configuration when it does. Everything else is the
// redirect to the upstream, as if there were no passkeys:
//
//   - a browser without the marker, for a request that does not ask for a passkey, is somebody who has none here;
//   - a request whose acr_values this boundary enforces and that does not list the passkey acr cannot be met by one;
//   - an installation may have passkeys off.
//
// The configuration is read only when the first two leave a use for it, so a sign-in with no passkey costs no more than before. A
// request that the browser's session answers, and prompt=none, never come here (Authorize).
func (s *Service) passkeyOffered(ctx context.Context, marker, acrValues string) (*PasskeyConfig, error) {
	if marker != passkeyMark && acrValues == "" {
		return nil, nil //nolint:nilnil // nil is "no page"
	}
	pk, err := s.opts.Config.Passkeys(ctx)
	switch {
	case errors.Is(err, errPasskeysOff):
		return nil, nil //nolint:nilnil // nil is "no page"
	case err != nil:
		return nil, unavailable("config", err)
	}
	if acrValues != "" && !slices.Contains(strings.Split(acrValues, " "), pk.ACR()) {
		return nil, nil //nolint:nilnil // nil is "no page"
	}
	return pk, nil
}

// passkeySignInPage begins an assertion for the pending sign-in of the cookie id pendingID and gives the page. location is the
// upstream's authorization request, and h the headers that the redirect to it would have had. upstream and application are what
// the page names (passkeySigninHTML).
func (s *Service) passkeySignInPage(ctx context.Context, pk *PasskeyConfig, pendingID, location, upstream, application string, h ...*typev2alpha1.Header) (*connect.Response[typev2alpha1.HttpReply], error) {
	options, sealed, err := s.assertBegin(ctx, pk, pendingID)
	if err != nil {
		return nil, err
	}
	cookie, ok := cookieOfCeremony(sealed)
	if !ok {
		return nil, internal("ceremony", errors.New("cookie"))
	}
	return passkeySigninHTML(ctx, options, location, upstream, application,
		append(h, setCeremonyCookie(cookie, int(ceremonyLife/time.Second)))...), nil
}

// passkeyRefusal is the closed audit reason of an assertion that is refused, and false for an error that is not a refusal.
func passkeyRefusal(err error) (string, bool) {
	switch {
	case errors.Is(err, errPasskeyExpired):
		return reasonCookie, true
	case errors.Is(err, errPasskeyOther):
		return reasonState, true
	case errors.Is(err, errPasskeyReplay):
		return reasonReuse, true
	case errors.Is(err, errPasskeyUnknown):
		return reasonPasskeyUnknown, true
	case errors.Is(err, errPasskeyClone):
		return reasonPasskeyClone, true
	case errors.Is(err, errPasskeyHeld):
		return reasonHeld, true
	case errors.Is(err, errPasskeyResponse):
		return reasonPasskey, true
	}
	return "", false
}

// PasskeySignIn takes the browser's answer to the sign-in page. The two cookies hold everything it believes: the ceremony with the
// challenge, and the pending sign-in that the ceremony names. A refusal of the assertion is one page and one status whatever the
// reason is, an unknown credential, a held person, another origin, a copied key or an expired ceremony, so the answer tells nobody
// which passkeys and people exist (REQ-AUTHN-024); the reason is in the audit record. After the assertion the sign-in is the
// callback's: admit holds it to what the client asked, asks policy and writes the code.
//
// Every answer is made fit for a form post (afterPost), because the redirects of admit go to other origins.
func (s *Service) PasskeySignIn(ctx context.Context, req *connect.Request[sessionv2alpha1.PasskeySignInRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	r := req.Msg
	ctx = withOutside(ctx, r.GetOutside())
	now := s.now()
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	// who is whom the record is about: nobody, then the client of the pending sign-in, then the person of a verified passkey.
	tenant, who := b.GetDefaultTenant(), (*audit.Subject)(nil)
	// The ceremony is spent by its answer. The sign-in cookie is not cleared: it may be of another request that this browser began
	// since, and a refusal here must not end that one.
	refuse := func(reason string) (*connect.Response[typev2alpha1.HttpReply], error) {
		logRefusal(actionPasskeySignin, "access_denied", reason, "")
		if aerr := s.record(ctx, audited{action: actionPasskeySignin, tenant: tenant, subject: who, reason: reason}); aerr != nil {
			return nil, aerr
		}
		return passkeyRefusedPage(ctx, clearCeremonyCookie()), nil
	}
	pending, sessions, err := s.openSignin(ctx, r.GetSigninCookie(), r.GetSessionCookie(), now)
	switch {
	case errors.Is(err, errNotOurs):
		return refuse(reasonCookie)
	case err != nil:
		return nil, unavailable("key", err)
	}
	pendingID, _, _ := strings.Cut(r.GetSigninCookie(), ".")
	tenant = pending.GetTenant()
	who = clientSubject(tenant, pending.GetClientId())
	// A pending registration has no client to answer: it ends in the callback and nowhere else.
	if pending.GetEnrol() {
		return refuse(reasonState)
	}
	sealed, ok := ceremonyOfCookie(r.GetCookie())
	if !ok {
		return refuse(reasonCookie)
	}
	cl, reason, err := s.pendingClient(ctx, pending)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		return refuse(reason)
	}
	pk, err := s.opts.Config.Passkeys(ctx)
	switch {
	case errors.Is(err, errPasskeysOff):
		return refuse(reasonPasskeysOff)
	case err != nil:
		return nil, unavailable("config", err)
	}
	l, err := s.assertFinish(ctx, pk, tenant, pendingID, sealed, []byte(r.GetResponse()), now)
	if l != nil {
		who = personSubject(tenant, l.rec.GetSubject())
	}
	if err != nil {
		if reason, ok := passkeyRefusal(err); ok {
			return refuse(reason)
		}
		return nil, err
	}

	// A passkey says that the person is here, and nothing about whether the organisation still knows them: past upstream_recheck the
	// upstream is asked again. The browser goes there for the same pending sign-in, so the client gets its answer from the callback.
	// Nothing is written: the passkey signed nobody in. The upstream is asked for an authentication within the window (max_age), or
	// it could answer from a single sign-on session that is older, and the passkey would stay past it.
	if seen := l.rec.GetUpstreamCheckedAt(); seen == nil || now.Sub(seen.AsTime()) > pk.UpstreamRecheck() {
		location, err := s.beginUpstream(ctx, b, within(pending, pk.UpstreamRecheck()))
		switch {
		case errors.Is(err, errUpstreamRefused):
			return refuse(reasonUpstream)
		case err != nil:
			return nil, err
		}
		logRefusal(actionPasskeySignin, "login_required", reasonUpstreamRecheck, cl.GetId())
		if aerr := s.record(ctx, audited{action: actionPasskeySignin, tenant: tenant, subject: who, reason: reasonUpstreamRecheck}); aerr != nil {
			return nil, aerr
		}
		return afterPost(ctx, redirect(location, clearCeremonyCookie())), nil
	}

	// What sluis verified itself, a moment ago: the acr the operator gave passkeys, the methods of the class, and now. The class
	// never makes hwk, because no attestation is verified (REQ-AUTHN-085).
	acr := pk.ACR()
	assure := assurance{acr: &acr, amr: amrOf(l.rec.GetClass()), amrPresent: true, authTime: now, hasAuthTime: true}
	out, err := s.admit(ctx, &admission{
		action: actionPasskeySignin, boundary: b, pending: pending, client: cl, now: now, who: who,
		spent:  []*typev2alpha1.Header{clearCookie(), clearCeremonyCookie()},
		assure: assure, account: l.rec.GetAccount(), subject: l.rec.GetSubject(),
		verbs: []string{"create", "update"},
		person: func(context.Context, []byte, bool) (string, bool, error) {
			return l.rec.GetSubject(), false, nil
		},
		settle: func(ctx context.Context, _ string, _ bool, grant []byte) error {
			return s.touchPasskey(ctx, tenant, grant, l)
		},
		// The session is held to upstream_recheck from the same moment as the passkey (sessionMeets).
		session: func(ctx context.Context, subject string, grant []byte) (string, time.Time, []*typev2alpha1.Header, error) {
			return s.keepSession(ctx, tenant, sessions, authenticated{
				subject: subject, account: l.rec.GetAccount(), client: pending.GetClientId(), assure: assure, upstreamChecked: l.rec.GetUpstreamCheckedAt(),
			}, now, grant)
		},
		recorded: func(bool) map[string]any { return map[string]any{"passkey_class": l.rec.GetClass()} },
		extra:    []*typev2alpha1.Header{setPasskeyCookie()},
	})
	switch {
	case errors.Is(err, errPasskeyReplay):
		// Another assertion with this passkey was written between the read and the write of this one.
		return refuse(reasonReuse)
	case err != nil:
		return nil, err
	}
	return afterPost(ctx, out), nil
}

// passkeysOn says whether the installation has passkeys, for a step that works without the answer: a configuration that cannot be
// read is logged and is "no" here.
func (s *Service) passkeysOn(ctx context.Context) bool {
	_, err := s.opts.Config.Passkeys(ctx)
	if err != nil && !errors.Is(err, errPasskeysOff) {
		slog.Error("passkey configuration not read", "code", connect.CodeOf(err).String())
	}
	return err == nil
}

// within is the pending sign-in with a max_age of at most window, for the request to the upstream alone: the pending sign-in in the
// cookie keeps what the client asked, and only that is held against the client's request at the callback.
func within(p *sessionv2alpha1.PendingSignIn, window time.Duration) *sessionv2alpha1.PendingSignIn {
	most := int64(window / time.Second)
	if p.MaxAge != nil && p.GetMaxAge() <= most {
		return p
	}
	p = proto.Clone(p).(*sessionv2alpha1.PendingSignIn)
	p.MaxAge = &most
	return p
}

// upstreamAuthenticatedAt is when the person authenticated at the upstream, for upstream_recheck: the upstream's auth_time, because
// a full sign-in is what is needed again (ADR 0017), and an answer from a single sign-on session is not one. An upstream that states
// no auth_time gives nothing better than the moment sluis saw its answer, and a time in the future is not taken.
func upstreamAuthenticatedAt(a assurance, now time.Time) time.Time {
	if a.hasAuthTime && a.authTime.Before(now) {
		return a.authTime
	}
	return now
}

// sawUpstream keeps in a person's passkeys that they authenticated at the upstream at the time at, under the grant of that sign-in:
// a passkey signs in for upstream_recheck after it. Only the passkeys of this account are written, because each is decided on the
// account it was registered after, and a time never goes back.
//
// It never fails the sign-in, which is good without it: a failure is logged, and leaves the passkey with the earlier time, so the
// person is sent to the upstream sooner. A passkey that was used at the same moment keeps that write; this one is dropped.
func (s *Service) sawUpstream(ctx context.Context, tenant, subject, account string, grant []byte, at time.Time) {
	list, err := s.passkeysOf(ctx, tenant, subject)
	if err != nil {
		return // logged where it failed
	}
	for _, p := range list {
		if p.rec.GetAccount() != account || !p.rec.GetUpstreamCheckedAt().AsTime().Before(at) {
			continue
		}
		next := proto.Clone(p.rec).(*sessionv2alpha1.StaffPasskey)
		next.UpstreamCheckedAt = timestamppb.New(at)
		if err := s.touchPasskey(ctx, tenant, grant, &passkeyLogin{stored: p, next: next}); err != nil {
			slog.Info("the upstream sign-in was not kept in a passkey", "code", connect.CodeOf(err).String())
		}
	}
}

// passkeySigninScript is the one inline script of the sign-in page, byte for byte, and it holds no data, as passkeyScript: entry
// allows exactly this text by its hash (actors/entry/src/pages.rs, PASSKEY_SIGNIN_SCRIPT), and a test compares the two.
const passkeySigninScript = `(function(){var f=document.forms[0],m=document.getElementById("message");f.addEventListener("submit",function(e){e.preventDefault();if(!window.PublicKeyCredential||!PublicKeyCredential.parseRequestOptionsFromJSON){m.textContent="This browser cannot use a passkey here. Use the other way to sign in.";return}var o;try{o=PublicKeyCredential.parseRequestOptionsFromJSON(JSON.parse(f.dataset.options))}catch(x){m.textContent="The passkey could not be started. Use the other way to sign in.";return}navigator.credentials.get({publicKey:o}).then(function(c){f.elements.response.value=JSON.stringify(c.toJSON());f.submit()},function(){m.textContent="The passkey was not used. You can try again, or use the other way to sign in."})})})();` //nolint:gosec // a script, not a credential

// passkeySigninHTML is the sign-in page. It asks for no identifier, and its options are the same for everyone but for the challenge
// (REQ-AUTHN-020): it does not say who has a passkey. The way to the upstream is a plain link, so it works in a browser that runs no
// scripts. upstream is the host of the upstream's issuer, which the link names, and application the client's name, which may be
// empty.
func passkeySigninHTML(ctx context.Context, options []byte, location, upstream, application string, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	to := ""
	if application != "" {
		to = `<p class="lead">to continue to <strong>` + html.EscapeString(application) + "</strong></p>\n"
	}
	with := "Continue with your organisation"
	if upstream != "" {
		with = "Continue with your account at " + html.EscapeString(upstream)
	}
	out := htmlReply(http.StatusOK, pageDocument(issuerHost(ctx), "", ` data-sluis-page="passkey-signin"`, "", "Sign in",
		to+`<div class="stack"><form method="post" action="/passkeys/signin" data-sluis-action="passkey-signin" data-options="`+html.EscapeString(string(options))+`">
<input type="hidden" name="response" value="">
<button type="submit" class="main">Use a passkey</button>
</form>
<p class="way"><a href="`+html.EscapeString(location)+`" data-sluis-action="upstream">`+with+`</a></p></div>
<p id="message" role="status"></p>
<noscript><p>A passkey needs a browser that runs scripts. You can use the other way to sign in.</p></noscript>
`+requestRef(ctx)+`<script>`+passkeySigninScript+`</script>
`), h...)
	out.Msg.Page = pagePasskeySignin
	return out
}

// passkeyRefusedPage is the one answer to an assertion that is refused. It holds no value of the request and does not say why.
func passkeyRefusedPage(ctx context.Context, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusBadRequest, "passkey-signin-error", "The passkey did not sign you in",
		`<p>Go back to the application and start again. If it happens again, use the other way to sign in.</p>
`, h...)
}
