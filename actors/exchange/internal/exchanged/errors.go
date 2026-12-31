package exchanged

import (
	"fmt"
	"time"
)

// The error codes of the token endpoint that exchange answers with (RFC 6749 section 5.2; RFC 8693 section 2.2.2).
const (
	codeInvalidRequest     = "invalid_request"
	codeInvalidClient      = "invalid_client"
	codeInvalidTarget      = "invalid_target"
	codeInvalidScope       = "invalid_scope"
	codeUnsupportedGrant   = "unsupported_grant_type"
	codeUnauthorizedClient = "unauthorized_client"
)

// The closed reasons of a refusal, as the audit record says them (REQ-EXCH-009). A reason names the check that
// refused and never a value. The caller of the endpoint sees only the OAuth error code.
const (
	reasonGrantType     = "grant_type"
	reasonSubjectToken  = "subject_token"
	reasonSubjectType   = "subject_token_type"
	reasonRequestedType = "requested_token_type"
	reasonActorToken    = "actor_token"
	reasonResource      = "resource"
	reasonScope         = "scope"
	reasonAudience      = "audience"
	reasonSignInClient  = "sign_in_client"
	reasonClient        = "client"
	reasonClientAuth    = "client_authentication"
	reasonClientMethods = "client_authentication_methods"
	reasonClientKind    = "client_kind"
	// A client assertion that was not accepted, and one that was presented again.
	reasonAssertion       = "client_assertion"
	reasonAssertionReplay = "client_assertion_replay"
	reasonIssuer          = "issuer"
	reasonSignature       = "signature"
	reasonClaims          = "claims"
	reasonExpired         = "expired"
	reasonReplay          = "replay"
	reasonProofKind       = "proof_kind"
	reasonPerson          = "person"
	reasonSessionEnded    = "session_ended"
	reasonPolicy          = "policy"
	reasonLifetime        = "lifetime"
	// A client or a session chain that is not a person's own: an agent.
	reasonSessionClass = "session_class"

	// A Kubernetes token (ADR 0109).
	reasonNotBound      = "not_bound"      // it names no pod, or has no jti
	reasonTokenAudience = "token_audience" // it is not for sluis alone
	reasonTarget        = "target"         // a request for a key names no target that can exist (ADR 0107)
	reasonRateLimit     = "rate_limit"     // a workload asked for keys more often than the limit of a caller (ADR 0107)
	reasonTokenLife     = "token_life"     // it lives longer than an hour, or does not say since when

	// The path of a front that exchanges an agent's token (ADR 0097).
	reasonDelegation    = "delegation"     // `act` is not one step by the token's own client
	reasonFront         = "front"          // the token is not for the server that asks
	reasonConsent       = "consent"        // no consent stands behind the token
	reasonHeld          = "held"           // the person is held
	reasonNoAgents      = "no_agents"      // the audience takes no agents
	reasonFrontAudience = "front_audience" // the front asks for a token for itself
	reasonPolicyAgent   = "policy_agent"   // policy does not name this pair of servers
)

// refused is an answer in the form of the token endpoint: a status 400 with an OAuth error code. The reason is for
// the audit record only.
type refused struct {
	code   string
	reason string
	// wait is set on a refusal for the rate alone: how long it is until the caller may ask again.
	wait time.Duration
}

func (r *refused) Error() string { return fmt.Sprintf("refused: %s (%s)", r.code, r.reason) }

func invalidRequest(reason string) error { return &refused{code: codeInvalidRequest, reason: reason} }
func invalidTarget(reason string) error  { return &refused{code: codeInvalidTarget, reason: reason} }

// invalidClient is the answer to a client whose authentication is not accepted (RFC 6749 section 5.2).
func invalidClient() error {
	return &refused{code: codeInvalidClient, reason: reasonClientAuth}
}

// outage is a dependency that did not answer. exchange fails closed: the call ends in a Connect error, never in an
// answer on a weaker basis (ADR 0017, "Directory outages").
type outage struct {
	reason string // the dependency: store, policy, signer, key, directory or audit
	err    error
}

func (o *outage) Error() string { return "unavailable: " + o.reason }
func (o *outage) Unwrap() error { return o.err }

func unavailable(reason string, err error) error { return &outage{reason, err} }
