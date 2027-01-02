package sessiond

import (
	"context"
	"log/slog"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"sluis.id/kits/go/audit"
)

// OCSF class 3002 is Authentication (0030 "The class mapping"): a sign-in is 3002 / 1 Logon; the stages of a token
// stay activity 99 and name themselves; the end of a session is 3002 / 2 Logoff.
const classAuthentication = 3002

// The actions of session: metadata.event_code. The table is code (0030 "The action table is code").
const (
	ActionSignout   = "session.signout"
	ActionAuthorize = "session.authorize"
	ActionSignin    = "session.signin"
	ActionToken     = "session.token"
	ActionRefresh   = "session.refresh"
	ActionChainEnd  = "session.chain.end"
	ActionUserInfo  = "session.userinfo"
	ActionRevoke    = "session.revoke"
	// ActionSessionList and ActionSessionEnd are an operator's calls over another person's sign-ins (ADR 0098). The first is also
	// the reading of which programs were told that one ended (ADR 0108).
	ActionSessionList = "session.list"
	ActionSessionEnd  = "session.end"
	// ActionPersonHold, ActionPersonRelease and ActionPersonHolds are an operator's calls over another person's hold (ADR 0099).
	ActionPersonHold    = "person.hold"
	ActionPersonRelease = "person.release"
	ActionPersonHolds   = "person.holds"
	// ActionPersonList is an operator's reading of who has signed in (ADR 0111).
	ActionPersonList = "person.list"
	// ActionPersonRewrap is one page of an operator's re-seal of the records of people (ADR 0115).
	ActionPersonRewrap = "person.rewrap"
	// ActionPersonPasskeys and ActionPersonPasskeyRemove are an operator's calls over another person's passkeys (ADR 0106).
	ActionPersonPasskeys      = "person.passkeys"
	ActionPersonPasskeyRemove = "person.passkey_remove"
	// ActionLogoutDelivery is a logout token delivered to a client, or given up (ADR 0060).
	ActionLogoutDelivery = "session.logout_delivery"

	// A passkey is added in three steps (0017 "Passkeys"): the request that sends the person to the upstream again, the
	// callback that admits them and shows the registration page, and the registration itself.
	ActionPasskeyAdd      = "session.passkey_add"
	ActionPasskeyEnrol    = "session.passkey_enrol"
	ActionPasskeyRegister = "session.passkey_register"

	// ActionPasskeySignin is a sign-in with a passkey, without the upstream: a logon like ActionSignin, and an action of its own
	// so that an operator can tell what each person was signed in by.
	ActionPasskeySignin = "session.passkey_signin"

	// The steps of a device authorization (RFC 8628) apart from its redemption, which is an ActionToken.
	ActionDeviceIssue   = "session.device_issue"
	ActionDeviceApprove = "session.device_approve"
	ActionDeviceDeny    = "session.device_deny"
	ActionDeviceExpire  = "session.device_expire"
	// ActionDeviceShow is the approval page showing a person the request behind a code, or refusing to.
	ActionDeviceShow = "session.device_show"

	// The consent page of an agent client (ADR 0100): shown, and the person's answer to it.
	ActionConsentShow    = "session.consent_show"
	ActionConsentApprove = "session.consent_approve"
	ActionConsentDeny    = "session.consent_deny"
)

var (
	actionSignout   = audit.Action{Name: ActionSignout, ClassUID: classAuthentication, ActivityID: 2}
	actionAuthorize = audit.Action{Name: ActionAuthorize, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Authorize"}
	actionSignin    = audit.Action{Name: ActionSignin, ClassUID: classAuthentication, ActivityID: 1}
	actionToken     = audit.Action{Name: ActionToken, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Token Grant"}
	actionRefresh   = audit.Action{Name: ActionRefresh, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Token Refresh"}
	actionChainEnd  = audit.Action{Name: ActionChainEnd, ClassUID: classAuthentication, ActivityID: 2}
	actionUserInfo  = audit.Action{Name: ActionUserInfo, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "UserInfo"}
	actionRevoke    = audit.Action{Name: ActionRevoke, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Token Revocation"}

	actionSessionList = audit.Action{Name: ActionSessionList, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Session List"}
	actionSessionEnd  = audit.Action{Name: ActionSessionEnd, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Session End"}

	actionPersonHold    = audit.Action{Name: ActionPersonHold, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Person Hold"}
	actionPersonRelease = audit.Action{Name: ActionPersonRelease, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Person Release"}
	actionPersonHolds   = audit.Action{Name: ActionPersonHolds, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Person Holds"}
	actionPersonList    = audit.Action{Name: ActionPersonList, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Person List"}
	actionPersonRewrap  = audit.Action{Name: ActionPersonRewrap, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Person Rewrap"}

	actionPersonPasskeys      = audit.Action{Name: ActionPersonPasskeys, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Person Passkeys"}
	actionPersonPasskeyRemove = audit.Action{Name: ActionPersonPasskeyRemove, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Person Passkey Remove"}

	actionLogoutDelivery = audit.Action{Name: ActionLogoutDelivery, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Logout Delivery"}

	actionPasskeyAdd      = audit.Action{Name: ActionPasskeyAdd, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Passkey Add"}
	actionPasskeyEnrol    = audit.Action{Name: ActionPasskeyEnrol, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Passkey Enrol"}
	actionPasskeyRegister = audit.Action{Name: ActionPasskeyRegister, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Passkey Register"}
	actionPasskeySignin   = audit.Action{Name: ActionPasskeySignin, ClassUID: classAuthentication, ActivityID: 1}

	actionDeviceIssue   = audit.Action{Name: ActionDeviceIssue, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Device Issue"}
	actionDeviceApprove = audit.Action{Name: ActionDeviceApprove, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Device Approve"}
	actionDeviceDeny    = audit.Action{Name: ActionDeviceDeny, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Device Deny"}
	actionDeviceExpire  = audit.Action{Name: ActionDeviceExpire, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Device Expire"}
	actionDeviceShow    = audit.Action{Name: ActionDeviceShow, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Device Show"}

	actionConsentShow    = audit.Action{Name: ActionConsentShow, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Consent Show"}
	actionConsentApprove = audit.Action{Name: ActionConsentApprove, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Consent Approve"}
	actionConsentDeny    = audit.Action{Name: ActionConsentDeny, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Consent Deny"}
)

// The kinds of identity session names in a record (0029 "Pseudonyms": the kind is part of the pseudonym's input). A
// step with no person yet concerns the client; a step with a person concerns the person.
const (
	subjectPerson = "person"
	subjectClient = "client"
)

// The closed reasons of a failed step. A reason names the rule that refused and never a value.
const (
	reasonSigningRate     = "rate_outside_signing"    // from outside, past the bound on ID tokens signed with RS256 (signrate.go)
	reasonClient          = "client"                  // unknown client, or one session does not serve
	reasonRedirectURI     = "redirect_uri"            // not the client's registered redirect_uri
	reasonRequest         = "request"                 // a parameter missing, repeated or malformed
	reasonPKCE            = "pkce"                    // no S256 challenge, or the verifier does not match
	reasonACR             = "acr_values"              // the acr_values are malformed, or the authentication met none of them
	reasonMaxAge          = "max_age"                 // the upstream's authentication is older than the client allowed, or undated
	reasonPrompt          = "prompt"                  // a prompt that is malformed, or asks for what session does not show (consent, an account chooser)
	reasonFresh           = "fresh"                   // prompt=login or max_age=0, and the upstream's authentication is not from this request, or its time cannot be right
	reasonNoSession       = "no_session"              // prompt=none, and the browser has no session that meets the request
	reasonCookie          = "cookie"                  // the sign-in cookie is missing, altered or expired
	reasonState           = "state"                   // the callback's state is not the one sent, or the passkey ceremony is of another request
	reasonUpstream        = "upstream"                // the upstream refused or failed the sign-in
	reasonDenied          = "denied"                  // policy denied
	reasonHeld            = "held"                    // the person is held
	reasonCode            = "code"                    // an unknown, expired or spent code
	reasonReuse           = "reuse"                   // a spent code or refresh token presented again
	reasonRefresh         = "refresh_token"           // an unknown refresh token
	reasonExpired         = "expired"                 // the session reached its idle or absolute limit, or a device authorization its end
	reasonStepUp          = "step_up"                 // policy asks for a fresher authentication
	reasonScope           = "scope"                   // a scope outside the grant
	reasonClientSecret    = "client_secret"           // a public client sent a secret
	reasonNonce           = "nonce"                   // a request without PKCE carries no nonce of its own
	reasonClientAuth      = "client_auth"             // a confidential client sent no secret or the wrong one, or the credentials cannot be read
	reasonClientMethods   = "client_methods"          // the request used two client authentication methods
	reasonAssertion       = "client_assertion"        // a client assertion was not accepted, or the client has no keys
	reasonAssertionReplay = "client_assertion_replay" // a client assertion was presented again
	reasonHint            = "id_token_hint"           // the hint is not an ID token of this issuer for the client, or the person who signed in is not its subject
	reasonPin             = "subject_claim"           // the upstream's subject claim is not the one its issuer's first link pinned
	reasonTokenType       = "token_type"              // a token of a type the endpoint does not revoke (an access token)
	reasonRevoked         = "revoked"                 // the client revoked a refresh token of the chain
	reasonPasskeysOff     = "passkeys_off"            // the installation has no FrontHost or no SignInMethods: passkeys are off
	reasonNoPerson        = "no_person"               // the account has no person yet: a passkey is added to a person who has signed in before
	reasonPasskey         = "passkey"                 // the browser's answer is not an answer to this ceremony, or the credential is taken
	reasonDeviceOff       = "device_off"              // the client is not set to the device authorization grant
	reasonSignedOut       = "signed_out"              // the browser session the sign-in was made under has ended
	reasonDeviceDenied    = "device_denied"           // a person denied the device authorization
	reasonConcurrentPoll  = "concurrent_poll"         // another poll of the device redeemed its code while this one signed
	reasonResource        = "resource"                // not one declared resource, or not the one of the sign-in (invalid_target)
	reasonResourceDenied  = "resource_denied"         // policy denied the person the resource client or the resource
	reasonSessionClass    = "session_class"           // the client's sessions are not a person's own: an agent client
	reasonLeavers         = "leavers"                 // the upstream of the sign-in declares no way sluis learns that a person left
	reasonSessionCap      = "session_cap"             // the person has as many agent sessions of the client at the resource as the cap allows

	// A sign-in with a passkey names three more. The person sees one page for all of them (REQ-AUTHN-024).
	reasonPasskeyUnknown  = "passkey_unknown"  // no credential of this id, or its user handle is not the one in the answer
	reasonPasskeyClone    = "passkey_clone"    // the counter of a device-bound passkey did not rise
	reasonPasskeyFits     = "passkey_fits"     // the beginning of an id that a removal names fits more than one passkey
	reasonUpstreamRecheck = "upstream_recheck" // the person's last sign-in at the upstream is too long ago; the browser went there for the same request
	reasonDeclined        = "declined"         // the person chose to stay signed in on the sign-out page
	reasonIncomplete      = "incomplete"       // not every sign-in that was to end did: the person can press the button again; or a sign-in that made a person failed after it
	reasonSelf            = "self"             // an operator's hold or release of themselves, or the removal of a passkey of their own
	reasonChanged         = "changed"          // the hold was changed while it was being released
	reasonConsentRevoked  = "consent_revoked"  // the person or an operator ended an agent session
	reasonConfirmation    = "confirmation"     // the console asked for an ending without its two steps, or with a handle that is not one of this call

	// Why a logout token was given up (logout.go).
	reasonLogoutRefused   = "refused"   // the client answered 400
	reasonLogoutExhausted = "exhausted" // the attempts ran out
)

// reasons is the closed list of the words above: the only reasons a refusal is logged or audited with.
var reasons = []string{
	reasonBearer, reasonBearerType, reasonBearerClient, reasonSessionEnded, reasonBearerActor,
	reasonClient, reasonRedirectURI, reasonRequest, reasonPKCE, reasonACR, reasonMaxAge, reasonNoSession, reasonCookie, reasonState, reasonUpstream,
	reasonDenied, reasonHeld, reasonCode, reasonReuse, reasonRefresh, reasonExpired, reasonStepUp, reasonScope,
	reasonClientSecret, reasonNonce, reasonClientAuth, reasonClientMethods, reasonAssertion, reasonAssertionReplay, reasonHint, reasonPin, reasonTokenType, reasonRevoked,
	reasonPasskeysOff, reasonNoPerson, reasonPasskey, reasonPasskeyUnknown, reasonPasskeyClone, reasonPasskeyFits, reasonUpstreamRecheck,
	reasonDeviceOff, reasonDeviceDenied, reasonConcurrentPoll, reasonSignedOut, reasonDeclined, reasonIncomplete, reasonLogoutRefused, reasonLogoutExhausted,
	reasonResource, reasonResourceDenied, reasonSessionClass, reasonSelf, reasonChanged, reasonConsentRevoked, reasonLeavers, reasonSessionCap,
	reasonConfirmation, reasonSigningRate,
}

// logRefusal writes the log line of a refusal at the authorization, the callback or the token endpoint (REQ-OBS-020 to
// 022). It names the OAuth error the caller was given, the closed reason and the client when the installation declares
// it, and nothing the caller sent: not the query, the state, a challenge, a code, a token or the client id of a client
// that is not declared. A refusal is the caller's mistake or the person's no, so it is logged at info; a failed
// dependency is logged at error where it fails (unavailable).
func logRefusal(a audit.Action, code, reason, declaredClient string) {
	attrs := []any{"action", a.Name, "error", code, "reason", reason}
	if declaredClient != "" {
		attrs = append(attrs, "client_id", declaredClient)
	}
	slog.Info("refused", attrs...)
}

// audited is the outcome of one step, as the audit record names it.
type audited struct {
	action  audit.Action
	tenant  string
	subject *audit.Subject
	policy  *audit.PolicyRef
	reason  string // empty on success
	sluis   map[string]any
}

func (s *Service) event(a audited) audit.Event {
	ev := audit.Event{Action: a.action, Status: audit.StatusSuccess, Tenant: a.tenant, Subject: a.subject, Policy: a.policy, ProductObject: a.sluis}
	if a.reason != "" {
		ev.Status, ev.StatusCode = audit.StatusFailure, a.reason
		// A refusal is audited whatever else fails (ADR 0005): when key@ cannot make the pseudonym of the client or the person
		// it concerns, the record is written with `unknown` in its place, and is not lost with the name.
		ev.SubjectBestEffort = true
	}
	return ev
}

// owedWait is how long session goes on for a caller who waits no more: for the record of what it has done, and for a delete that
// has begun.
const owedWait = 5 * time.Second

// owed is ctx for the record of something that has happened already. The caller can have gone away, or its time can be over, and
// the record is made all the same.
func owed(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), owedWait)
}

// begun is ctx for one delete, with what is written of it. A caller who goes away stops an ending between two deletes and never in
// the middle of one, or an item would be gone that is in no count and no record. It has the time of the call, and never less than
// owedWait.
func begun(ctx context.Context) (context.Context, context.CancelFunc) {
	until := time.Now().Add(owedWait)
	if d, ok := ctx.Deadline(); ok && d.After(until) {
		until = d
	}
	return context.WithDeadline(context.WithoutCancel(ctx), until)
}

// record hands a step to the audit transport. A success is recorded or the step fails: a sign-in, a code or a token
// whose audit fact was not accepted must not leave session (fail closed), so the error is returned and the caller
// returns unavailable. A failed step is recorded best effort: the caller already answers with the refusal, and an
// audit outage must not turn a refusal into something else.
//
// A failed step is recorded although its caller has gone away (owed): what it did before it failed is done, and nobody gets out of
// the record of a refusal by hanging up.
func (s *Service) record(ctx context.Context, a audited) error {
	// A success fails its step when its fact is not accepted, so the fact is not lost and is not counted
	// (EmitRequired); a failed step is best effort, and a loss is counted for the log (Emit).
	emit := s.opts.Audit.EmitRequired
	if a.reason != "" {
		emit = s.opts.Audit.Emit
		var cancel context.CancelFunc
		ctx, cancel = owed(ctx)
		defer cancel()
	}
	err := emit(ctx, s.event(a))
	if err == nil {
		return nil
	}
	slog.Error("audit emit failed", "action", a.action.Name)
	if a.reason != "" {
		return nil
	}
	return refusal.New(connect.CodeUnavailable, "audit", "")
}

func personSubject(tenant, subject string) *audit.Subject {
	return &audit.Subject{Tenant: tenant, Kind: subjectPerson, Value: subject}
}

func clientSubject(tenant, clientID string) *audit.Subject {
	return &audit.Subject{Tenant: tenant, Kind: subjectClient, Value: clientID}
}
