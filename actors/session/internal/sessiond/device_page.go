package sessiond

import (
	"context"
	"encoding/base64"
	"errors"
	"html"
	"net/http"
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

// The approval page of the device authorization grant (RFC 8628 section 3.3).
//
//  1. GET /device (DevicePage) needs a fit session: a live browser session whose latest authentication has a second factor and
//     is at most deviceAuthMaxAge old, of a person who is not held, whom policy admits to the verification client
//     (Boundary.device_verification_client). Without one the person signs in as at /authorize, and the callback sends the
//     browser back here (PendingSignIn.device_page).
//  2. POST /device (DeviceLookup) takes the typed code and shows what asks (REQ-AUTHN-117). The code goes into the form
//     cookie, with the session it was shown to.
//  3. POST /device/decision (DeviceDecision) approves or denies that code. The session is read again, and it must be the
//     one the page was shown to.
//
// A code never travels in a link, so no link approves or even fills in a code.

// deviceAuthMaxAge is how old the authentication of the session may be: an approval hands a session to another machine, so
// it takes a recent sign-in and not one of the morning.
const deviceAuthMaxAge = 15 * time.Minute

// amrMFA is the method that says more than one factor was used (RFC 8176), as the upstream states it or as sluis does for a
// passkey.
const amrMFA = "mfa"

func hasMFA(a assurance) bool { return slices.Contains(a.amr, amrMFA) }

// approver is the signed-in person of a request of the page.
type approver struct {
	tenant  string
	session *browserSession
}

// The ways a request of the page has no approver.
var (
	errApproverNone = errors.New("sessiond: no session")             // sign in
	errApproverWeak = errors.New("sessiond: the session is not fit") // sign in again, asked anew
)

// deviceClient is the client that the page's sign-in is decided on, and the boundary's tenant. ok false says the page is off.
func (s *Service) deviceClient(ctx context.Context, b *configv2alpha1.Boundary) (cl *configv2alpha1.InstallationClient, tenant string, ok bool, err error) {
	id := b.GetDeviceVerificationClient()
	if id == "" {
		return nil, b.GetDefaultTenant(), false, nil
	}
	cl, err = s.opts.Config.Client(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, b.GetDefaultTenant(), false, nil
	case err != nil:
		return nil, "", false, unavailable("client", err)
	}
	if k := cl.GetKind(); (k != kindPublic && k != kindConfidential) || !humanSessions(cl) {
		return nil, b.GetDefaultTenant(), false, nil
	}
	if tenant, err = tenantOf(b, cl); err != nil {
		return nil, "", false, internal("tenant", err)
	}
	return cl, tenant, true, nil
}

// approverOf reads the browser's session and holds it to what an approval needs. reason is the one of a refusal that signing in
// does not mend (a hold, a policy that refuses), and "" otherwise.
func (s *Service) approverOf(ctx context.Context, cl *configv2alpha1.InstallationClient, tenant, cookie string, now time.Time) (ap *approver, reason string, err error) {
	entries, err := s.openSessionCookie(ctx, cookie)
	if err != nil {
		return nil, "", unavailable("key", err)
	}
	e := entryOf(entries, tenant)
	if e == nil {
		return nil, "", errApproverNone
	}
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, "", unavailable("config", err)
	}
	bs, err := s.readSession(ctx, e, now, life)
	switch {
	case errors.Is(err, errNoSession):
		return nil, "", errApproverNone
	case err != nil:
		return nil, "", err
	}
	// sessionMeets holds the age of the authentication, and a passkey session to upstream_recheck.
	maxAge := int64(deviceAuthMaxAge / time.Second)
	ok, err := s.sessionMeets(ctx, bs.rec, &sessionv2alpha1.PendingSignIn{Tenant: tenant, MaxAge: &maxAge}, now)
	if err != nil {
		return nil, "", err
	}
	assure := sessionAssurance(bs.rec)
	if !ok || !hasMFA(assure) {
		return nil, "", errApproverWeak
	}
	subject := bs.rec.GetSubject()
	held, err := s.sealed.held(ctx, tenant, subject)
	if err != nil {
		return nil, "", unavailable("store", err)
	}
	if held {
		return nil, reasonHeld, errApproverNone
	}
	v, err := s.decide(ctx, question{
		tenant: tenant, subject: subject, accounts: []string{bs.rec.GetAccount()}, state: stateLive,
		client: cl, assure: assure, now: now, verbs: []string{"create"},
	})
	if err != nil {
		return nil, "", unavailable("policy", err)
	}
	if !v.allow {
		if len(v.stepUp) > 0 {
			return nil, "", errApproverWeak
		}
		return nil, reasonDenied, errApproverNone
	}
	return &approver{tenant: tenant, session: bs}, "", nil
}

// recordDevice records a refused or a made step of the page.
func (s *Service) recordDevice(ctx context.Context, action audit.Action, tenant string, ap *approver, clientID, reason string) error {
	a := audited{action: action, tenant: tenant, reason: reason}
	if ap != nil {
		a.subject = personSubject(tenant, ap.session.rec.GetSubject())
	}
	if clientID != "" {
		a.sluis = map[string]any{"client_id": clientID}
	}
	if reason != "" {
		logRefusal(action, "access_denied", reason, "")
	}
	return s.record(ctx, a)
}

// DevicePage serves GET /device.
func (s *Service) DevicePage(ctx context.Context, req *connect.Request[sessionv2alpha1.DevicePageRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	now := s.now()
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	cl, tenant, on, err := s.deviceClient(ctx, b)
	if err != nil {
		return nil, err
	}
	if !on {
		if aerr := s.recordDevice(ctx, actionDeviceShow, tenant, nil, "", reasonDeviceOff); aerr != nil {
			return nil, aerr
		}
		return deviceRefusedPage(ctx), nil
	}
	ap, reason, err := s.approverOf(ctx, cl, tenant, req.Msg.GetSessionCookie(), now)
	switch {
	case reason != "":
		if aerr := s.recordDevice(ctx, actionDeviceShow, tenant, nil, "", reason); aerr != nil {
			return nil, aerr
		}
		return deviceRefusedPage(ctx), nil
	case errors.Is(err, errApproverNone):
		return s.deviceSignIn(ctx, b, cl, tenant, "", now)
	case errors.Is(err, errApproverWeak):
		// The session is there and is not enough: the upstream is asked to authenticate the person anew, so that its single
		// sign-on session does not answer with the same authentication.
		return s.deviceSignIn(ctx, b, cl, tenant, "login", now)
	case err != nil:
		return nil, err
	}
	return s.deviceEntryPage(ctx, ap, now)
}

// deviceSignIn sends the person to the upstream and keeps a pending sign-in that ends on this page and not at a client.
func (s *Service) deviceSignIn(ctx context.Context, b *configv2alpha1.Boundary, cl *configv2alpha1.InstallationClient, tenant, prompt string, now time.Time) (*connect.Response[typev2alpha1.HttpReply], error) {
	up, err := s.opts.Config.Upstream(ctx, s.opts.UpstreamName)
	if err != nil {
		return nil, unavailable("upstream", err)
	}
	var tok [3]string
	for i := range tok {
		if tok[i], err = randomToken(); err != nil {
			return nil, internal("random", err)
		}
	}
	pid, err := randomID()
	if err != nil {
		return nil, internal("random", err)
	}
	maxAge := int64(deviceAuthMaxAge / time.Second)
	pending := &sessionv2alpha1.PendingSignIn{
		ClientId: cl.GetId(), Tenant: tenant, Upstream: up.GetName(), Prompt: prompt, MaxAge: &maxAge, DevicePage: true,
		UpstreamState: tok[0], UpstreamNonce: tok[1], UpstreamVerifier: tok[2],
		CreatedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(pendingLife)),
	}
	location, err := s.beginUpstream(ctx, b, pending)
	switch {
	case errors.Is(err, errUpstreamRefused):
		if aerr := s.recordDevice(ctx, actionDeviceShow, tenant, nil, "", reasonUpstream); aerr != nil {
			return nil, aerr
		}
		return deviceRefusedPage(ctx), nil
	case err != nil:
		return nil, err
	}
	envelope, err := s.keys.sealFlow(ctx, pendingKind, pid, pending)
	if err != nil {
		return nil, unavailable("key", err)
	}
	cookie := pid + "." + base64.RawURLEncoding.EncodeToString(envelope)
	return redirect(location, setCookie(cookie, cookieMaxAge)), nil
}

// devicePageURL is the address of the page, which DeviceAuthorization answers as verification_uri and the callback of the
// page's sign-in returns to.
func devicePageURL(b *configv2alpha1.Boundary) string {
	return strings.TrimSuffix(b.GetIssuer(), "/") + "/device"
}

// deviceEntryPage is the form for the user code.
func (s *Service) deviceEntryPage(ctx context.Context, ap *approver, now time.Time) (*connect.Response[typev2alpha1.HttpReply], error) {
	csrf, cookie, err := s.bindForm(ctx, &sessionv2alpha1.FormBinding{Page: formDevice, SessionId: ap.session.id}, now)
	if err != nil {
		return nil, err
	}
	return htmlPage(ctx, http.StatusOK, "device-code", "Sign in a device", `<p class="lead">Type the code that your device shows.</p>
<p class="note">Enter it only if you started the sign-in on that device yourself. Nobody from support will ever ask you to enter a code.</p>
<form method="post" action="/device" data-sluis-action="device-code">
`+csrfField(csrf)+`
<p><label>Code <input type="text" name="user_code" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="16" required></label></p>
<div class="stack"><button type="submit" class="main">Continue</button></div>
</form>
`, cookie), nil
}

// devicePost is what the two posts of the page have in common: the session, and the form this browser was shown. done is the
// answer of a refusal.
func (s *Service) devicePost(ctx context.Context, action audit.Action, sessionCookie, formCookie, csrf string, now time.Time) (ap *approver, form *sessionv2alpha1.FormBinding, done *connect.Response[typev2alpha1.HttpReply], err error) {
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, nil, nil, unavailable("boundary", err)
	}
	cl, tenant, on, err := s.deviceClient(ctx, b)
	if err != nil {
		return nil, nil, nil, err
	}
	refuse := func(reason string) (*approver, *sessionv2alpha1.FormBinding, *connect.Response[typev2alpha1.HttpReply], error) {
		if aerr := s.recordDevice(ctx, action, tenant, ap, "", reason); aerr != nil {
			return nil, nil, nil, aerr
		}
		return nil, nil, deviceRestartPage(ctx, clearFormCookie()), nil
	}
	if !on {
		return refuse(reasonDeviceOff)
	}
	ap, reason, err := s.approverOf(ctx, cl, tenant, sessionCookie, now)
	switch {
	case reason != "":
		return refuse(reason)
	case errors.Is(err, errApproverNone):
		return refuse(reasonNoSession)
	case errors.Is(err, errApproverWeak):
		return refuse(reasonStepUp)
	case err != nil:
		return nil, nil, nil, err
	}
	form, err = s.openForm(ctx, formDevice, formCookie, csrf, now)
	switch {
	case errors.Is(err, errForm):
		return refuse(reasonCookie)
	case err != nil:
		return nil, nil, nil, err
	}
	if !equal(form.GetSessionId(), ap.session.id) {
		return refuse(reasonNoSession)
	}
	return ap, form, nil, nil
}

// DeviceLookup serves POST /device: the request behind a typed code. A code that is malformed, unknown, over, decided or of
// another tenant is one answer.
func (s *Service) DeviceLookup(ctx context.Context, req *connect.Request[sessionv2alpha1.DeviceLookupRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	r, now := req.Msg, s.now()
	ap, _, done, err := s.devicePost(ctx, actionDeviceShow, r.GetSessionCookie(), r.GetFormCookie(), r.GetCsrf(), now)
	if done != nil || err != nil {
		return done, err
	}
	code, id, dc, err := s.pendingDevice(ctx, r.GetUserCode(), ap.tenant, now)
	switch {
	case errors.Is(err, errUserCode):
		if aerr := s.recordDevice(ctx, actionDeviceShow, ap.tenant, ap, "", reasonCode); aerr != nil {
			return nil, aerr
		}
		return deviceNoCodePage(ctx, clearFormCookie()), nil
	case err != nil:
		return nil, err
	}
	from := &sessionv2alpha1.DeviceRequest{}
	switch err := s.keys.openFlow(ctx, deviceRequestAddr, id, dc.GetSealedRequest(), from); {
	case errors.Is(err, errNotOurs):
		// The key that sealed it is gone: what the person must see cannot be shown, so nothing can be approved.
		if aerr := s.recordDevice(ctx, actionDeviceShow, ap.tenant, ap, dc.GetClientId(), reasonCode); aerr != nil {
			return nil, aerr
		}
		return deviceNoCodePage(ctx, clearFormCookie()), nil
	case err != nil:
		return nil, unavailable("key", err)
	}
	// The client may have become an agent since the device asked: then there is nothing to approve.
	ok, err := s.mayApprove(ctx, dc.GetClientId())
	if err != nil {
		return nil, err
	}
	if !ok {
		if aerr := s.recordDevice(ctx, actionDeviceShow, ap.tenant, ap, dc.GetClientId(), reasonSessionClass); aerr != nil {
			return nil, aerr
		}
		return deviceNoCodePage(ctx, clearFormCookie()), nil
	}
	// A person approves what they can see: a device that asks for a resource shows its declared name and URI, and one
	// whose resource is not declared any more cannot be approved.
	var res *declaredResource
	if uri := dc.GetResource(); uri != "" {
		res, err = s.resourceOf(ctx, uri)
		switch {
		case errors.Is(err, errResourceUndeclared):
			if aerr := s.recordDevice(ctx, actionDeviceShow, ap.tenant, ap, dc.GetClientId(), reasonResource); aerr != nil {
				return nil, aerr
			}
			return deviceNoCodePage(ctx, clearFormCookie()), nil
		case err != nil:
			return nil, err
		}
	}
	csrf, cookie, err := s.bindForm(ctx, &sessionv2alpha1.FormBinding{Page: formDevice, SessionId: ap.session.id, UserCode: code}, now)
	if err != nil {
		return nil, err
	}
	if err := s.recordDevice(ctx, actionDeviceShow, ap.tenant, ap, dc.GetClientId(), ""); err != nil {
		return nil, err
	}
	return deviceConfirmPage(ctx, code, dc, res, from, csrf, cookie), nil
}

// pendingDevice reads the device authorization that waits for a decision under the typed code. errUserCode says there is none.
func (s *Service) pendingDevice(ctx context.Context, typed, tenant string, now time.Time) (code, id string, dc *sessionv2alpha1.DeviceCode, err error) {
	code, ok := normalUserCode(typed)
	if !ok {
		return "", "", nil, errUserCode
	}
	if id, err = s.keys.deviceID(ctx, code); err != nil {
		return "", "", nil, unavailable("key", err)
	}
	it, err := s.devices.Get(ctx, "", id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return "", "", nil, errUserCode
	case err != nil:
		return "", "", nil, unavailable("store", err)
	}
	dc = it.Value
	if dc.GetState() != devicePending || deviceOver(now, dc) || dc.GetTenant() != tenant {
		return "", "", nil, errUserCode
	}
	return code, id, dc, nil
}

// DeviceDecision serves POST /device/decision: approve or deny the code that the page showed.
func (s *Service) DeviceDecision(ctx context.Context, req *connect.Request[sessionv2alpha1.DeviceDecisionRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	r, now := req.Msg, s.now()
	action := actionDeviceDeny
	if r.GetDecision() == "approve" {
		action = actionDeviceApprove
	}
	ap, form, done, err := s.devicePost(ctx, action, r.GetSessionCookie(), r.GetFormCookie(), r.GetCsrf(), now)
	if done != nil || err != nil {
		return done, err
	}
	refuse := func(reason string, page *connect.Response[typev2alpha1.HttpReply]) (*connect.Response[typev2alpha1.HttpReply], error) {
		if aerr := s.recordDevice(ctx, action, ap.tenant, ap, "", reason); aerr != nil {
			return nil, aerr
		}
		return page, nil
	}
	if (r.GetDecision() != "approve" && r.GetDecision() != "deny") || form.GetUserCode() == "" {
		return refuse(reasonRequest, deviceRestartPage(ctx, clearFormCookie()))
	}
	rec := ap.session.rec
	if r.GetDecision() == "approve" {
		err = s.approveDevice(ctx, form.GetUserCode(), deviceApproval{
			tenant: ap.tenant, subject: rec.GetSubject(), accounts: []string{rec.GetAccount()},
			authenticatedAt: rec.GetStartedAt().AsTime(), assure: sessionAssurance(rec), browserSession: ap.session.id,
		})
	} else {
		err = s.denyDevice(ctx, form.GetUserCode(), ap.tenant, rec.GetSubject())
	}
	switch {
	case errors.Is(err, errUserCode):
		return refuse(reasonCode, deviceNoCodePage(ctx, clearFormCookie()))
	case err != nil:
		return nil, err
	}
	if action.Name == ActionDeviceApprove {
		return htmlPage(ctx, http.StatusOK, "device-approved", "Device approved", `<p>The device is signing in as you. You can close this page and go back to the device.</p>
<p>If you did not mean to approve it, tell whoever runs this sign-in.</p>
`, clearFormCookie()), nil
	}
	return htmlPage(ctx, http.StatusOK, "device-denied", "Device denied", `<p>The device was not signed in. You can close this page.</p>
`, clearFormCookie()), nil
}

// deviceConfirmPage shows what asks, with the two actions. Everything that came from the device or its client is escaped.
func deviceConfirmPage(ctx context.Context, code string, dc *sessionv2alpha1.DeviceCode, res *declaredResource, from *sessionv2alpha1.DeviceRequest, csrf string, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	or := func(v string) string {
		if v == "" {
			return "not known"
		}
		return v
	}
	row := func(name, field, value string) string {
		return `<dt>` + name + `</dt><dd data-sluis-field="` + field + `">` + html.EscapeString(value) + "</dd>\n"
	}
	resource := ""
	if res != nil {
		resource = row("Access to", "resource", res.resource.GetDisplayName()+" ("+res.uri()+")")
	}
	return htmlPage(ctx, http.StatusOK, "device-confirm", "Approve this device?",
		`<p class="note">A device asks to sign in as you. Approve only if you started this yourself, on a device you have in front of you, and it shows the code below. If someone sent you the code or asked you to enter it, choose Deny.</p>
<dl>
`+row("Code", "user_code", shownUserCode(code))+
			row("Application", "client", dc.GetClientId())+
			resource+
			row("Permissions", "scope", dc.GetScope())+
			row("Internet address", "address", or(from.GetAddress()))+
			row("Asked at", "time", dc.GetCreatedAt().AsTime().UTC().Format(dateTimeForm))+
			row("Program", "user_agent", or(from.GetUserAgent()))+
			`</dl>
<p>The address and the program are what the device sent, and a device can lie about its program.</p>
<form method="post" action="/device/decision" data-sluis-action="device-decision">
`+csrfField(csrf)+`
<div class="pair"><button type="submit" name="decision" value="deny" data-sluis-action="deny">Deny</button>
<button type="submit" name="decision" value="approve" data-sluis-action="approve">Approve</button></div>
</form>
`, h...)
}

// deviceNoCodePage is the one answer to every code that waits for no decision: unknown, expired, used and another tenant's are
// not told apart.
func deviceNoCodePage(ctx context.Context, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusBadRequest, "device-no-code", "No device waits for this code", `<p>Check the code on your device, or start the sign-in on the device again.</p>
<p><a href="/device" data-sluis-action="again">Enter a code</a></p>
`, h...)
}

// deviceRestartPage answers a post that is not the answer to the page this browser was shown.
func deviceRestartPage(ctx context.Context, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusForbidden, "device-restart", "Start again", `<p>This page is no longer valid. Nothing was approved.</p>
<p><a href="/device" data-sluis-action="again">Start again</a></p>
`, h...)
}

// deviceRefusedPage is the fixed page of a person who cannot use the page at all.
func deviceRefusedPage(ctx context.Context, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusForbidden, "device-refused", "Device sign-in is not available", `<p>You cannot approve a device here.</p>
`, h...)
}
