package sessiond

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/store"
)

// Sign-out that a client starts (OpenID Connect RP-Initiated Logout 1.0, #779): GET and POST /end_session.
//
// The endpoint ends nothing. It shows the page of GET /signout, and the post of that page (SignOut) is what ends the
// sessions, so that a page of another site can never end one by itself. What the request adds is where the person may be
// sent afterwards: only to a post_logout_redirect_uri that the client registered, and only when the client is known, from
// an id_token_hint that verifies or from client_id. That place is kept in the sealed form cookie, never in the page, and is
// held to the client's declaration again when the person has confirmed.
//
// The hint is only ever used to name the client. It chooses no session: the session that ends is the one the cookie names.
// The hint is not put in a URL, a log or an audit record.

// maxLogoutHint bounds an id_token_hint of this endpoint. It is entry's bound of one value, so that a token with many groups
// is still read.
const maxLogoutHint = 8 * 1024

// The values of SignOutRequest.decision, the buttons of the page. The page of GET /signout has one button with no value.
const (
	decisionSignOut = "sign_out"
	decisionStay    = "stay"
)

// logoutTarget is what a request to end the session may do beyond ending it: client is the client that asks, when it is
// known, and uri (with state) is where the person may be sent, when the client registered it.
type logoutTarget struct {
	client, uri, state string
}

// location is the registered URI with the state added to its query. The URI itself is not rewritten.
func (t logoutTarget) location() string {
	if t.state == "" {
		return t.uri
	}
	sep := "?"
	if strings.Contains(t.uri, "?") {
		sep = "&"
	}
	return t.uri + sep + "state=" + url.QueryEscape(t.state)
}

// mayReturn says whether a sign-out that the client started may send the browser to uri: one of its post_logout_redirects,
// matched as its redirects are, under the same floor for plain http.
func mayReturn(environment string, cl *configv2alpha1.InstallationClient, uri string) bool {
	return len(uri) <= maxRedirectURI && redirectRegistered(cl.GetPostLogoutRedirects(), uri) &&
		plainRedirectAllowed(environment, cl, uri)
}

// logoutHintClient is the client that an id_token_hint was made for. ok is false when the hint is not an ID token that this
// issuer signed with a key that its key set holds today (a key that no longer signs counts, a revoked one does not). The
// expiry is not checked (REQ-SESS-008). An error is signer failing.
func (s *Service) logoutHintClient(ctx context.Context, issuer, hint string) (client string, ok bool, err error) {
	if len(hint) > maxLogoutHint {
		return "", false, nil
	}
	tok, err := jose.ParseSignedCompact(hint, []jose.SignatureAlgorithm{jose.ES384, jose.RS256})
	if err != nil || len(tok.Signatures) != 1 {
		return "", false, nil
	}
	sig := tok.Signatures[0]
	// The type of an ID token (an access token, at+jwt, is not a hint).
	if typ, _ := sig.Protected.ExtraHeaders[jose.HeaderType].(string); typ != "JWT" || sig.Header.KeyID == "" {
		return "", false, nil
	}
	payload, ok, err := s.verified(ctx, tok, sig.Header.KeyID)
	if err != nil || !ok {
		return "", false, err
	}
	var c struct {
		Iss string          `json:"iss"`
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
	}
	if json.Unmarshal(payload, &c) != nil || c.Iss != issuer || c.Sub == "" {
		return "", false, nil
	}
	var one string
	var many []string
	switch {
	case json.Unmarshal(c.Aud, &one) == nil:
	case json.Unmarshal(c.Aud, &many) == nil && len(many) == 1:
		one = many[0]
	default:
		return "", false, nil
	}
	return one, one != "", nil
}

// logoutTargetOf reads the client and the return address of a request. A hint that fails, and a hint and a client_id that
// name different clients, leave nothing: the person can still sign out, and is sent nowhere.
func (s *Service) logoutTargetOf(ctx context.Context, issuer, environment string, r *sessionv2alpha1.EndSessionRequest) (logoutTarget, error) {
	var t logoutTarget
	id := r.GetClientId()
	if hint := r.GetIdTokenHint(); hint != "" {
		aud, ok, err := s.logoutHintClient(ctx, issuer, hint)
		if err != nil {
			return t, err
		}
		if !ok || (id != "" && id != aud) {
			logRefusal(actionSignout, "invalid_request", reasonHint, "")
			return t, nil
		}
		id = aud
	}
	if id == "" {
		return t, nil
	}
	cl, err := s.opts.Config.Client(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return t, nil
	case err != nil:
		return t, unavailable("client", err)
	}
	if k := cl.GetKind(); k != kindPublic && k != kindConfidential {
		return t, nil
	}
	t.client = cl.GetId()
	// A state that cannot be returned unchanged means no redirect, never a redirect with another state.
	if uri := r.GetPostLogoutRedirectUri(); mayReturn(environment, cl, uri) && vschar(r.GetState(), maxState, true) {
		t.uri, t.state = uri, r.GetState()
	}
	return t, nil
}

// EndSession serves GET and POST /end_session.
func (s *Service) EndSession(ctx context.Context, req *connect.Request[sessionv2alpha1.EndSessionRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	r, now := req.Msg, s.now()
	if r.GetCrossSite() {
		// A post from another site carries no session cookie (SameSite=Lax), so whether the person is signed in cannot be
		// told yet. The request is not read: the page sends it again from sluis's own origin.
		return continueSignOutPage(ctx, r), nil
	}
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	t, err := s.logoutTargetOf(ctx, b.GetIssuer(), b.GetEnvironment(), r)
	if err != nil {
		return nil, err
	}
	bs, _, err := s.liveSession(ctx, b.GetDefaultTenant(), r.GetSessionCookie(), now)
	if err != nil {
		return nil, err
	}
	if bs == nil {
		if t.uri == "" {
			return notSignedInPage(ctx), nil
		}
		// Nothing to end. The person goes back by their own click.
		return htmlPage(ctx, http.StatusOK, "signout-none", "Sign out", `<p>This browser is not signed in.</p>
<p><a href="`+html.EscapeString(t.location())+`" data-sluis-action="return">Return to the application</a></p>
`), nil
	}
	return s.signOutForm(ctx, bs, t, true, now)
}

// signOutForm is the page that asks the person to sign this browser out, with its form and the cookie that binds it: the
// page of GET /signout, and of /end_session, which names the client when it is known and has a button to decline.
func (s *Service) signOutForm(ctx context.Context, bs *browserSession, t logoutTarget, fromClient bool, now time.Time) (*connect.Response[typev2alpha1.HttpReply], error) {
	binding := &sessionv2alpha1.FormBinding{Page: formSignout, SessionId: bs.id}
	if t.uri != "" {
		binding.ClientId, binding.PostLogoutRedirectUri, binding.State = t.client, t.uri, t.state
	}
	csrf, cookie, err := s.bindForm(ctx, binding, now)
	if err != nil {
		return nil, err
	}
	asks := ""
	if t.client != "" {
		asks = `<p>The application <strong>` + html.EscapeString(t.client) + `</strong> asks you to sign out.</p>
`
	}
	buttons := `<div class="stack"><button type="submit" class="main">Sign out</button></div>`
	if fromClient {
		buttons = `<div class="stack"><button type="submit" name="decision" value="` + decisionSignOut + `">Sign out</button>
<button type="submit" name="decision" value="` + decisionStay + `">Stay signed in</button></div>`
	}
	// A sign-out that a client started has no link: following it would lose the way back to the client.
	others := ""
	if !fromClient {
		others = `<p><a href="/sessions" data-sluis-action="sessions-link">See your sign-ins, or sign out everywhere</a></p>
`
	}
	return htmlPage(ctx, http.StatusOK, "signout", "Sign out", asks+`<p>This ends the sign-in of this browser, and the sessions that applications and devices started from it: they cannot renew their tokens any more. A token that was already handed out works until it expires.</p>
<p><strong>Signing out does not end agent sessions that act for you.</strong> You end each of them on the page of your sign-ins. Your sign-ins in other browsers stay, and so does your sign-in at your identity provider.</p>
<form method="post" action="/signout" data-sluis-action="signout">
`+csrfField(csrf)+`
`+buttons+`
</form>
`+others, cookie), nil
}

// signedOut is the answer after the sessions of the browser ended. A sign-out that a client started goes back to the client,
// when its declaration still allows the address; every other gets the page that says so.
func (s *Service) signedOut(ctx context.Context, environment string, form *sessionv2alpha1.FormBinding, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	if uri := form.GetPostLogoutRedirectUri(); uri != "" {
		cl, err := s.opts.Config.Client(ctx, form.GetClientId())
		switch {
		case err == nil && mayReturn(environment, cl, uri):
			// The request was a form post, so the redirect is a page that goes on (afterPost).
			return afterPost(ctx, redirect(logoutTarget{uri: uri, state: form.GetState()}.location(), h...))
		case err != nil && !errors.Is(err, store.ErrNotFound):
			// The sessions are ended, so the request does not fail: the person gets the page of sluis.
			slog.Error("dependency failed", "dependency", "client", "code", connect.CodeOf(err).String())
		}
	}
	return signedOutPage(ctx, h...)
}

// continueSignOutPage carries a post from another site into a post from this origin, which has the session cookie. The values
// are in the form's fields, never in a URL.
func continueSignOutPage(ctx context.Context, r *sessionv2alpha1.EndSessionRequest) *connect.Response[typev2alpha1.HttpReply] {
	var fields strings.Builder
	for _, f := range [][2]string{
		{"id_token_hint", r.GetIdTokenHint()},
		{"client_id", r.GetClientId()},
		{"post_logout_redirect_uri", r.GetPostLogoutRedirectUri()},
		{"state", r.GetState()},
		// entry reads this: the next post is not sent back to this page.
		{"continue", "1"},
	} {
		if f[1] != "" {
			fields.WriteString(`<input type="hidden" name="` + f[0] + `" value="` + html.EscapeString(f[1]) + `">` + "\n")
		}
	}
	return htmlPage(ctx, http.StatusOK, "signout-continue", "Sign out", `<p>An application asks you to sign out. Nothing is signed out yet.</p>
<form method="post" action="/end_session" data-sluis-action="continue">
`+fields.String()+`<button type="submit" class="main">Continue</button>
</form>
`)
}

func staySignedInPage(ctx context.Context, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusOK, "signout-declined", "Still signed in", `<p>Nothing was signed out.</p>
`, h...)
}
