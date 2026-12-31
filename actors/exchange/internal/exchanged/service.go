package exchanged

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
	"sluis.id/gen/go/sluis/exchange/v2alpha1/exchangev2alpha1connect"
	"sluis.id/gen/go/sluis/integration/v2alpha1/integrationv2alpha1connect"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	"sluis.id/gen/go/sluis/policy/v2alpha1/policyv2alpha1connect"
	signerv2alpha1 "sluis.id/gen/go/sluis/signer/v2alpha1"
	"sluis.id/gen/go/sluis/signer/v2alpha1/signerv2alpha1connect"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/clientauth"
	"sluis.id/kits/go/k8stoken"
	"sluis.id/kits/go/rpc"
	"sluis.id/kits/go/store"
)

// Actor is the registry name of this actor.
const Actor = "exchange"

// unknownAudience is the client id policy is asked about when the audience is not a client. It is a valid id that no
// client may have: ValidateID accepts it, and config declares no client of this name.
const unknownAudience = "unknown-audience"

// maxField bounds a parameter of the request (the audience is a client id, at most 128 characters).
const maxField = 128

// Options are what a Service needs.
type Options struct {
	Boundary  string
	Config    *Config
	Directory Directory
	Policy    policyv2alpha1connect.PolicyServiceClient
	Signer    signerv2alpha1connect.SignerServiceClient
	Audit     *audit.Emitter
	// Minter is the adapter that makes keys for the targets of Cloudflare R2, the one type there is (ADR 0107).
	Minter integrationv2alpha1connect.CredentialMinterServiceClient
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Service is the ExchangeService.
type Service struct {
	exchangev2alpha1connect.UnimplementedExchangeServiceHandler
	opts     Options
	verifier *Verifier
	auth     *clientauth.Authenticator
	// assertions checks the signed assertion of a client that declares keys.
	assertions *clientauth.Assertions
	now        func() time.Time
	// keys counts the requests of each workload for a key.
	keys keyLimit
}

// New returns the service.
func New(o Options) (*Service, error) {
	if o.Boundary == "" || o.Config == nil || o.Directory == nil || o.Policy == nil || o.Signer == nil || o.Audit == nil || o.Minter == nil {
		return nil, errors.New("exchanged: Boundary, Config, Directory, Policy, Signer, Audit and Minter are required")
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	auth, err := clientauth.New(o.Config)
	if err != nil {
		return nil, err
	}
	assertions, err := clientauth.NewAssertions(o.Config.store, now)
	if err != nil {
		return nil, err
	}
	return &Service{opts: o, verifier: NewVerifier(o.Config, o.Signer, now), auth: auth, assertions: assertions, now: now}, nil
}

// ServerConfig is the configuration of the server on socket: the actor's registry name, and the call-graph check
// that registry.MayCall gives (the default of the kit). Mode 0660 lets the group of the process, to which entry
// belongs, connect.
func (s *Service) ServerConfig(socket string) rpc.ServerConfig {
	return rpc.ServerConfig{Actor: Actor, Boundary: s.opts.Boundary, Socket: socket, Mode: 0o660}
}

// Handler returns the handler of the contract under cfg's interceptor.
func (s *Service) Handler(cfg rpc.ServerConfig) rpc.Handler {
	path, h := exchangev2alpha1connect.NewExchangeServiceHandler(s, rpc.HandlerOptions(cfg)...)
	return rpc.Handler{Path: path, H: h}
}

// Serve serves the contract on socket until ctx ends.
func (s *Service) Serve(ctx context.Context, socket string) error {
	cfg := s.ServerConfig(socket)
	return rpc.Serve(ctx, cfg, s.Handler(cfg))
}

// Token is the token endpoint's exchange grant (RFC 8693). A request that is refused is answered in the form of the
// endpoint, with an OAuth error code; a dependency that does not answer is a Connect error, and no token is issued on
// a weaker basis. Every request is audited, and an exchange whose audit fact was not accepted does not leave.
func (s *Service) Token(ctx context.Context, req *connect.Request[exchangev2alpha1.TokenExchangeRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	a := &attempt{audience: audienceForRecord(req.Msg.GetAudience())}
	out, err := s.run(ctx, req.Msg, a)
	if aerr := s.audit(ctx, a, err); aerr != nil && err == nil {
		return nil, aerr
	}
	var r *refused
	var o *outage
	switch {
	case err == nil:
		return connect.NewResponse(out), nil
	case errors.As(err, &r):
		return connect.NewResponse(errorReply(r)), nil
	case errors.As(err, &o):
		slog.Error("exchange: a dependency did not answer", "dependency", o.reason)
		return nil, refusal.New(connect.CodeUnavailable, o.reason, "")
	}
	slog.Error("exchange: internal error", "reason", reasonOf(err))
	return nil, refusal.New(connect.CodeInternal, "internal", "")
}

// audit records the outcome of a request (REQ-EXCH-009). A failure of the audit itself is returned, and Token fails a
// success on it: the exchange does not leave. A refused or failed outcome is answered as it was whatever happens to its
// fact, so that fact is best effort: Emit, and a loss is counted for the log (0029 "Facts that are lost are counted").
func (s *Service) audit(ctx context.Context, a *attempt, err error) error {
	ev := a.event(err)
	emit := s.opts.Audit.Emit
	if err == nil {
		emit = s.opts.Audit.EmitRequired // the failure fails the call, so the fact is not lost and is not counted
	}
	if aerr := emit(ctx, ev); aerr != nil {
		slog.Error("audit emit failed", "action", ev.Action.Name)
		return refusal.New(connect.CodeUnavailable, "audit", "")
	}
	return nil
}

// resourceClient says whether an exchange may issue a token for the client (ADR 0051, REQ-EXCH-030). It follows from what
// the client declares and from nothing else: a client that can sign a person in, being public or having a redirect or the
// device grant, is a sign-in client, and its tokens come from a sign-in only.
func resourceClient(c *configv2alpha1.InstallationClient) bool {
	return c.GetKind() != "public" && len(c.GetRedirects()) == 0 && !c.GetDeviceAuthorization()
}

// run carries out one exchange. It returns the reply, or an error that is a *refused (an answer), an *outage (a
// dependency) or anything else (a bug).
func (s *Service) run(ctx context.Context, r *exchangev2alpha1.TokenExchangeRequest, a *attempt) (*typev2alpha1.HttpReply, error) {
	// Client authentication comes before anything else, so that a failure shows nothing of the subject or the
	// audience (REQ-EXCH-018, REQ-EXCH-019).
	requester, err := s.authenticate(ctx, r, a)
	if err != nil {
		return nil, err
	}
	// An agent client asks for no exchange itself (ADR 0018, "The classes"; a server in front of it does, ADR 0097). A
	// request without credentials is the public client's own exchange, whose client is held to the same when its token
	// is verified.
	if requester != nil && !humanSessions(requester) {
		return nil, &refused{code: codeUnauthorizedClient, reason: reasonSessionClass}
	}
	front := requester != nil && isFront(requester)
	if err := checkRequest(r, front); err != nil {
		return nil, err
	}
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("store", err)
	}
	tenant, err := TenantOf(b)
	if err != nil {
		return nil, unavailable("config", err)
	}
	a.tenant = tenant.ID
	accessLife, err := s.opts.Config.AccessLifetime(ctx)
	if err != nil {
		return nil, unavailable("store", err)
	}

	subject, err := s.verifier.Verify(ctx, r.GetSubjectToken(), b)
	if err != nil {
		a.subject = subject // the workload of a token that verified and is refused; nil for every other refusal
		// A public client that presents no credentials is known by the token it holds. The signature and the claims
		// of that token have verified when its client turns out to be gone, so a deleted or revoked client gets the
		// answer of one: invalid_client, as at the token endpoint of session (REQ-CLIENT-006). The audit reason stays
		// `client`, the lookup that failed. A token that does not verify is still invalid_request.
		var rf *refused
		if requester == nil && errors.As(err, &rf) && rf.reason == reasonClient {
			a.client, a.method = audienceForRecord(r.GetClientId()), "none"
			return nil, &refused{code: codeInvalidClient, reason: reasonClient}
		}
		return nil, err
	}
	// The token of an agent session is a subject for a server in front of the agent only. Every other caller, with
	// credentials or without, gets the answer and the record it always got.
	if subject.agent != nil && !front {
		return nil, invalidRequest(reasonSessionClass)
	}
	a.subject = subject
	if subject.Kind != KindOwn {
		// A proof of a trusted issuer is verified above, and marked as used where its kind is. What a workload may have for it
		// is a decision about a Workload, and policy's contract has no facts for one yet.
		// planned: workload exchange, with the first workload consumer (#961)
		return nil, invalidRequest(reasonProofKind)
	}
	if front {
		// A front presents an agent's token and nothing else: it gets no token from a person's own.
		if subject.agent == nil {
			return nil, &refused{code: codeUnauthorizedClient, reason: reasonClientKind}
		}
		return s.runAgent(ctx, r, a, requester, subject, b, tenant, accessLife)
	}
	// An authenticated client is the one that asks. It need not be the client the subject token was issued to: the
	// subject comes only from a public native client (REQ-EXCH-020, checked with the token) and the secret
	// authenticates the confidential client that exchanges it (confirmation C-3). A request with no credentials is
	// the public client's own exchange, and only that.
	if requester == nil {
		if !publicSelfExchange(r, subject) {
			return nil, invalidClient()
		}
		a.client, a.method = audienceForRecord(r.GetClientId()), "none"
		requester = subject.Client
	}

	// Everything that does not depend on the audience is checked first, so that a caller with a valid subject token
	// meets the same refusal, outage or answer whatever audience it names (REQ-EXCH-003).
	person, err := s.opts.Directory.Person(ctx, tenant.ID, subject)
	switch {
	case errors.Is(err, ErrUnknownPerson):
		return nil, invalidRequest(reasonPerson)
	case errors.Is(err, ErrSessionEnded):
		return nil, invalidRequest(reasonSessionEnded)
	case errors.Is(err, ErrSessionClass):
		return nil, invalidRequest(reasonSessionClass)
	case err != nil:
		return nil, unavailable("directory", err)
	}
	a.person = &person
	if _, _, ok := lifetime(s.now(), accessLife, 0, subject.Exp); !ok {
		return nil, invalidRequest(reasonLifetime)
	}

	// An audience that no exchange is for, an unknown one or a sign-in client, takes the path of a resource client: policy
	// is asked about a stand-in client, so the calls and the time are the same, and its answer is not used. Every refusal
	// that depends on the audience is the one invalid_target.
	client, err := s.opts.Config.Client(ctx, r.GetAudience())
	noTarget := ""
	switch {
	case errors.Is(err, store.ErrNotFound):
		noTarget = reasonAudience
	case err != nil:
		return nil, unavailable("store", err)
	case !resourceClient(client):
		noTarget = reasonSignInClient
	}
	audience := r.GetAudience()
	if noTarget != "" {
		client = &configv2alpha1.InstallationClient{Id: unknownAudience, Kind: "public"}
		audience = unknownAudience
	}
	verdict, err := s.decide(ctx, tenant, audience, client.GetRequires(), client.GetKind(), requester, subject, &person)
	if err != nil {
		return nil, err
	}
	if noTarget != "" {
		return nil, invalidTarget(noTarget)
	}
	a.decision = decisionOf(verdict)
	if !a.decision.allowed {
		return nil, invalidTarget(reasonPolicy)
	}

	now := s.now()
	iat, exp, ok := lifetime(now, accessLife, client.GetTtlCap().AsDuration(), subject.Exp)
	if !ok {
		// Only a client's ttl_cap of under a second gets here; it is the audience's refusal.
		return nil, invalidTarget(reasonLifetime)
	}
	// The sub is the person's own subject (ADR 0019, "Assigning a subject"), the one the sign-in's tokens carry: an
	// exchanged token never carries the sub of the token it was made from, but it is the same person's.
	sub := person.ID
	jti, err := newJTI()
	if err != nil {
		return nil, err
	}
	claims, err := claimsOf(b.GetIssuer(), sub, r.GetAudience(), requester.GetId(), iat, exp, jti, subject, groupsOf(verdict.GetGrantNames(), client))
	if err != nil {
		return nil, err
	}
	res, err := s.opts.Signer.SignToken(ctx, connect.NewRequest(&signerv2alpha1.SignTokenRequest{Typ: "at+jwt", ClaimsJson: claims}))
	if err != nil {
		slog.Error("exchange: signer refused or failed", "code", connect.CodeOf(err).String())
		return nil, unavailable("signer", err)
	}
	return successReply(res.Msg.GetToken(), exp-iat, ""), nil
}

// publicSelfExchange says whether a request that carries no client authentication is served: it is the exchange of a
// token that a public client of the native profile holds, by that same client (the decision of 2026-11-04, option (a),
// ADR 0022; REQ-EXCH-007 and REQ-EXCH-011). The client of the request must be named and must be the client the
// subject token was issued to, and mayBeExchanged has already limited a subject token of this boundary to the native
// profile of a public client. Every other exchange is made by an authenticated confidential client.
//
// The rule is this one function: `sluis token --audience` is the public client exchanging its own token. A public
// client that presents a secret never reaches it (authenticate refuses it, REQ-CLIENT-001).
func publicSelfExchange(r *exchangev2alpha1.TokenExchangeRequest, subject *Subject) bool {
	return r.GetClientId() != "" && r.GetClientId() == subject.ClientID
}

// authenticate checks the client credentials of a request (RFC 6749 section 2.3). It returns the confidential client
// that authenticated, or nil for a request that presents none. A failure is invalid_client with the one answer for
// a wrong secret, an unknown client, a public client that sends a secret (REQ-CLIENT-001) and a malformed header
// (REQ-EXCH-019), and the secret is fetched and compared on the same path for all of them. A request that uses two
// methods is an invalid request (RFC 6749 section 2.3). A client that declares keys authenticates with a signed
// assertion only (assertedClient).
func (s *Service) authenticate(ctx context.Context, r *exchangev2alpha1.TokenExchangeRequest, a *attempt) (*configv2alpha1.InstallationClient, error) {
	creds, present, err := clientauth.Parse(r.GetAuthorization(), r.GetClientId(), r.GetClientSecret(),
		r.GetClientAssertionType(), r.GetClientAssertion())
	switch {
	case !present:
		return nil, nil
	case errors.Is(err, clientauth.ErrBothMethods):
		return nil, invalidRequest(reasonClientMethods)
	case err != nil:
		return nil, invalidClient()
	}
	a.client, a.method = audienceForRecord(creds.ClientID), string(creds.Method)
	if creds.Method == clientauth.PrivateKeyJWT {
		return s.assertedClient(ctx, creds, a)
	}

	// One path for every client: the secret is asked for and compared, and the declaration is read, whether the
	// client exists, has a secret, or is public.
	ok, err := s.auth.Authenticate(ctx, creds)
	if err != nil {
		return nil, unavailable("store", err)
	}
	client, err := s.opts.Config.Client(ctx, creds.ClientID)
	known := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, unavailable("store", err)
	}
	// A client that exchanges is confidential (REQ-EXCH-007); a public client never authenticates by a secret.
	if !ok || !known || client.GetKind() != "confidential" || len(client.GetKeys()) > 0 {
		return nil, invalidClient()
	}
	a.authenticated = true
	return client, nil
}

// assertedClient authenticates a client by its assertion (private_key_jwt). The declaration and the boundary's issuer
// are read for every client, declared or not, with keys or without, and every refusal is the one invalid_client: the
// reason is for the log and the audit record. The assertion is marked used before anything is done for the client, over
// session and exchange (kits/go/clientauth).
func (s *Service) assertedClient(ctx context.Context, creds clientauth.Credentials, a *attempt) (*configv2alpha1.InstallationClient, error) {
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("store", err)
	}
	client, err := s.opts.Config.Client(ctx, creds.ClientID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, unavailable("store", err)
	}
	var keys []*configv2alpha1.ClientKey
	// Two kinds of client declare keys: a confidential one, and a resource client that is a server in front of another
	// (ADR 0097), which has no secret at all.
	if client.GetKind() == "confidential" || isFront(client) {
		keys = client.GetKeys()
	}
	why, err := s.assertions.Authenticate(ctx, creds, b.GetIssuer(), keys)
	switch {
	case err != nil:
		return nil, unavailable("store", err)
	case why == clientauth.WhyReplay:
		slog.Info("client assertion refused", "action", "token.exchange", "why", string(why))
		return nil, &refused{code: codeInvalidClient, reason: reasonAssertionReplay}
	case why != "":
		slog.Info("client assertion refused", "action", "token.exchange", "why", string(why))
		return nil, &refused{code: codeInvalidClient, reason: reasonAssertion}
	}
	a.authenticated = true
	return client, nil
}

// checkRequest checks the parameters of RFC 8693 section 2.1 that need no other fact.
// Only a front may name a `scope`, which narrows an agent's (ADR 0097).
func checkRequest(r *exchangev2alpha1.TokenExchangeRequest, front bool) error {
	switch {
	case r.GetGrantType() != grantTokenExchange:
		return &refused{code: codeUnsupportedGrant, reason: reasonGrantType}
	case r.GetActorToken() != "" || r.GetActorTokenType() != "":
		// REQ-EXCH-002: ignoring the parameter would imply delegation, which sluis does not provide (no `act`).
		return invalidRequest(reasonActorToken)
	case r.GetRequestedTokenType() != "" && r.GetRequestedTokenType() != tokenTypeAccess:
		// REQ-EXCH-008
		return invalidRequest(reasonRequestedType)
	case r.GetSubjectToken() == "":
		return invalidRequest(reasonSubjectToken)
	case r.GetSubjectTokenType() != tokenTypeAccess && r.GetSubjectTokenType() != tokenTypeJWT:
		return invalidRequest(reasonSubjectType)
	case r.GetScope() != "" && (!front || len(r.GetScope()) > maxScope):
		// The claims of a person's token have no scope (ADR 0020), so a narrower scope has nothing to narrow.
		return &refused{code: codeInvalidScope, reason: reasonScope}
	case r.GetResource() != "":
		// A resource indicator selects a registered client (ADR 0017). A sign-in serves the declared ones (ADR 0021
		// "Resources"); an exchange names its audience.
		// planned: resource indicators at the exchange
		return invalidTarget(reasonResource)
	case r.GetAudience() == "" || len(r.GetAudience()) > maxField:
		return invalidTarget(reasonAudience)
	}
	return nil
}

// decide asks policy whether the person's token may become a token for the audience (action token.exchange). The
// answer carries the full set of held grant names; exchange narrows it (policy.md, "How a person's grants are found").
func (s *Service) decide(ctx context.Context, t Tenant, audience string, requires []string, kind string, requester *configv2alpha1.InstallationClient, sub *Subject, p *Person) (*policyv2alpha1.DecideResponse, error) {
	return s.decideAction(ctx, policyExchange, t, audience, requires, kind, requester, sub, p)
}

// decideAction is decide for a named action: a front is also asked token.exchange_agent about the behind (ADR 0097),
// with the same facts.
func (s *Service) decideAction(ctx context.Context, action string, t Tenant, audience string, requires []string, kind string, requester *configv2alpha1.InstallationClient, sub *Subject, p *Person) (*policyv2alpha1.DecideResponse, error) {
	amr := append([]string{}, sub.AMR...)
	res, err := s.opts.Policy.Decide(ctx, connect.NewRequest(&policyv2alpha1.DecideRequest{
		Action:    action,
		Principal: &policyv2alpha1.EntityRef{Type: "Person", Id: p.ID},
		Resource:  &policyv2alpha1.EntityRef{Type: "Client", Id: audience},
		Tenant:    t.ID,
		Context: &policyv2alpha1.Authentication{
			Acr: sub.ACR, Amr: amr, AmrPresent: sub.AMRPresent, AuthAge: authAge(sub, s.now()),
		},
		Person: &policyv2alpha1.PersonFacts{Subject: p.ID, Accounts: p.Accounts, State: p.State, Org: p.Org},
		Client: &policyv2alpha1.ClientFacts{Id: audience, Requires: requires, Kind: kind},
		// The client that asks, authenticated or the public client's own: policy decides whether the person's and
		// the requester's facts together allow the credential (ADR 0007, ADR 0022).
		Requester: &policyv2alpha1.ClientFacts{Id: requester.GetId(), Requires: requester.GetRequires(), Kind: requester.GetKind()},
	}))
	if err != nil {
		path, _ := refusal.FieldPath(err)
		reason, _ := refusal.Reason(err)
		slog.Error("exchange: policy did not decide", "code", connect.CodeOf(err).String(), "reason", reason, "path", path)
		return nil, unavailable("policy", err)
	}
	return res.Msg, nil
}

// checker is a Directory that can say whether it is bound to the kinds it reads.
type checker interface {
	Check(ctx context.Context) error
}

// Check verifies the configuration and its reach: the Boundary reads and names a default tenant, the issuers of
// ExchangeTrust name keys at an acceptable URL, signer gives the key set, and the directory is bound. It returns the
// paths at fault.
func (s *Service) Check(ctx context.Context) []string {
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return []string{"boundary"}
	}
	var bad []string
	if _, err := TenantOf(b); err != nil {
		bad = append(bad, "boundary.default_tenant")
	}
	trust, err := s.opts.Config.Trust(ctx)
	if err != nil {
		return append(bad, "exchange_trust")
	}
	for i, ti := range trust.GetIssuers() {
		path := "exchange_trust.issuers[" + strconv.Itoa(i) + "]"
		if ti.GetIssuer() == "" || ti.GetProofKind() == "" || ti.GetProofKind() == KindOwn || len(ti.GetAudiences()) == 0 {
			bad = append(bad, path)
			continue
		}
		if len(ti.GetKeys()) > 0 {
			if _, err := k8stoken.DeclaredKeys(ti.GetKeys()); err != nil {
				bad = append(bad, path+".keys")
			}
			continue
		}
		if _, err := CheckURL(ti.GetJwksUri(), development(b)); err != nil {
			bad = append(bad, path+".jwks_uri")
		}
	}
	if _, err := s.verifier.ownKeys(ctx, false); err != nil {
		bad = append(bad, "signer.key_set")
	}
	if c, ok := s.opts.Directory.(checker); ok {
		if err := c.Check(ctx); err != nil {
			bad = append(bad, "directory")
		}
	}
	return bad
}
