// Package sessiond is session: the actor that serves the sign-in and token endpoints that entry routes to it
// (decision D-10: typed RPCs, not a mounted provider). It signs a person in at the upstream through
// adapter-upstream-oidc, keeps the person, the upstream link and the session chain in store@, asks policy for
// token.issue, and has signer sign the ID and access tokens.
//
// session holds no key. Everything sealed is sealed and opened at key@ (principle 18), and what session decides is
// only the flow: which redirect is allowed, which state matches, which code is spent, which chain is current.
package sessiond

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"sluis.id/gen/go/sluis/integration/v2alpha1/integrationv2alpha1connect"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/gen/go/sluis/persons/v2alpha1/personsv2alpha1connect"
	"sluis.id/gen/go/sluis/policy/v2alpha1/policyv2alpha1connect"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	"sluis.id/gen/go/sluis/session/v2alpha1/sessionv2alpha1connect"
	"sluis.id/gen/go/sluis/sessions/v2alpha1/sessionsv2alpha1connect"
	"sluis.id/gen/go/sluis/signer/v2alpha1/signerv2alpha1connect"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	"sluis.id/kits/go/adminsocket"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/clientauth"
	"sluis.id/kits/go/rpc"
	"sluis.id/kits/go/store"
)

// Actor is the registry name of this actor.
const Actor = "session"

// Options are what a Service needs. Each client is the Connect client of an actor the call graph lets session reach.
type Options struct {
	Boundary string
	Config   *Config
	Store    storev2alpha1connect.StoreServiceClient
	Keys     keyv2alpha1connect.KeyServiceClient
	Policy   policyv2alpha1connect.PolicyServiceClient
	Signer   signerv2alpha1connect.SignerServiceClient
	Upstream integrationv2alpha1connect.UpstreamServiceClient
	Audit    *audit.Emitter
	// UpstreamName names the Upstream to sign people in at. Empty means the only one the boundary declares.
	UpstreamName string
	// AdminSocket is where root on the node makes its calls (root.go); empty means that there is no such socket. Node is the
	// name of this node, which the records and the holds of those calls carry; AdminSocket needs it.
	AdminSocket, Node string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// HoldPages is how many pages of 200 holds a lookup of a person's hold reads before it fails closed; 0 means 1000
	// (200,000 holds of a tenant). A test lowers it.
	HoldPages int
	// LogoutTimeout bounds one delivery of a logout token; 0 means 10 s. A test lowers it.
	LogoutTimeout time.Duration
}

// Service is the session contract.
type Service struct {
	sessionv2alpha1connect.UnimplementedSessionServiceHandler
	opts   Options
	keys   keys
	sealed sealedStore

	// auth checks the secret of a confidential client at the token endpoint, and assertions the signed assertion of a
	// client that declares keys (kits/go/clientauth).
	auth *clientauth.Authenticator
	// outsideRS256 bounds the grants from outside that sign with RS256 (signrate.go).
	outsideRS256 rs256Bucket
	assertions   *clientauth.Assertions
	// signings are the signings of refreshes, shared by those that overlap (refresh_share.go).
	signings *signings

	codes   *store.Client[*sessionv2alpha1.AuthCode]
	chains  *store.Client[*sessionv2alpha1.SessionChain]
	devices *store.Client[*sessionv2alpha1.DeviceCode]
	// gates holds the cap of the agent sessions of a person and a client in the write that makes one (agent_token.go).
	gates *store.Client[*sessionv2alpha1.AgentSessionGate]

	// deliveries and out are the logout tokens that are owed, and the sending of them (logout.go).
	deliveries *store.Client[*sessionv2alpha1.LogoutDelivery]
	out        *logoutSender

	// keySet and endedChains serve the bearer check (bearer.go).
	keySet      keySet
	endedChains ended

	// adminAllow decides from the peer's uid who may use the admin socket (root.go): root.
	adminAllow func(uid uint32) bool
}

// New returns the service.
func New(o Options) (*Service, error) {
	if o.Boundary == "" || o.Config == nil || o.Store == nil || o.Keys == nil || o.Policy == nil || o.Signer == nil ||
		o.Upstream == nil || o.Audit == nil {
		return nil, errors.New("sessiond: Boundary, Config, Store, Keys, Policy, Signer, Upstream and Audit are required")
	}
	if o.AdminSocket != "" && !validNode(o.Node) {
		return nil, errors.New("sessiond: AdminSocket needs Node, the name of this node: at most 64 lower-case letters, digits, '-', '_' and '.'")
	}
	s := &Service{
		opts: o, keys: keys{o.Keys}, sealed: sealedStore{c: o.Store, keys: keys{o.Keys}, holdPages: o.HoldPages},
		adminAllow: adminsocket.RootOnly, signings: newSignings(),
	}
	var err error
	if s.auth, err = clientauth.New(o.Config); err != nil {
		return nil, err
	}
	if s.assertions, err = clientauth.NewAssertions(o.Store, s.now); err != nil {
		return nil, err
	}
	if s.codes, err = store.New(o.Store, "AuthCode", func() *sessionv2alpha1.AuthCode { return &sessionv2alpha1.AuthCode{} }); err != nil {
		return nil, err
	}
	if s.chains, err = store.New(o.Store, "SessionChain", func() *sessionv2alpha1.SessionChain { return &sessionv2alpha1.SessionChain{} }); err != nil {
		return nil, err
	}
	if s.devices, err = store.New(o.Store, "DeviceCode", func() *sessionv2alpha1.DeviceCode { return &sessionv2alpha1.DeviceCode{} }); err != nil {
		return nil, err
	}
	if s.gates, err = store.New(o.Store, "AgentSessionGate", func() *sessionv2alpha1.AgentSessionGate { return &sessionv2alpha1.AgentSessionGate{} }); err != nil {
		return nil, err
	}
	if s.deliveries, err = store.New(o.Store, "LogoutDelivery", func() *sessionv2alpha1.LogoutDelivery { return &sessionv2alpha1.LogoutDelivery{} }); err != nil {
		return nil, err
	}
	s.out = newLogoutSender(o.LogoutTimeout)
	return s, nil
}

func (s *Service) now() time.Time {
	if s.opts.Now != nil {
		return s.opts.Now()
	}
	return time.Now()
}

// ServerConfig is the configuration of the server on socket: the actor's registry name and the call-graph check that
// registry.MayCall gives, narrowed for console to the calls it uses, with ConsoleService for it alone (mayCall). entry and console may
// call; nobody else.
func (s *Service) ServerConfig(socket string) rpc.ServerConfig {
	return rpc.ServerConfig{Actor: Actor, Boundary: s.opts.Boundary, Socket: socket, Mode: 0o660, Allow: mayCall}
}

// handlers is every service of the socket of the contract.
func (s *Service) handlers(cfg rpc.ServerConfig) []rpc.Handler {
	return []rpc.Handler{s.Handler(cfg), s.SessionsHandler(cfg), s.PersonsHandler(cfg), s.ConsoleHandler(cfg)}
}

// Handler returns the handler of the contract under cfg's interceptor.
func (s *Service) Handler(cfg rpc.ServerConfig) rpc.Handler {
	path, h := sessionv2alpha1connect.NewSessionServiceHandler(s, append(rpc.HandlerOptions(cfg), connect.WithInterceptors(s.pageContext()))...)
	return rpc.Handler{Path: path, H: h}
}

// SessionsHandler returns the handler of the sessions service, an operator's calls over another person's sign-ins
// (operator.go), under cfg's interceptor. It is served on the same socket.
func (s *Service) SessionsHandler(cfg rpc.ServerConfig) rpc.Handler {
	path, h := sessionsv2alpha1connect.NewSessionsServiceHandler(s, rpc.HandlerOptions(cfg)...)
	return rpc.Handler{Path: path, H: h}
}

// PersonsHandler returns the handler of the persons service, an operator's hold and release of another person
// (persons.go), under cfg's interceptor. It is served on the same socket.
func (s *Service) PersonsHandler(cfg rpc.ServerConfig) rpc.Handler {
	path, h := personsv2alpha1connect.NewPersonsServiceHandler(s, rpc.HandlerOptions(cfg)...)
	return rpc.Handler{Path: path, H: h}
}

// Serve serves the contract on socket until ctx ends. Beside it run the loop that delivers logout tokens and the counters,
// on the socket named after this one with .metrics before .sock, and the admin socket when there is one. An admin socket that
// cannot be served ends Serve, as at key@: it is the way in of an emergency, and must not be missing without a word.
func (s *Service) Serve(ctx context.Context, socket string) error {
	return s.serve(ctx, s.ServerConfig(socket))
}

func (s *Service) serve(ctx context.Context, cfg rpc.ServerConfig) error {
	ctx, cancel := context.WithCancel(ctx)
	var (
		beside sync.WaitGroup
		admin  error
	)
	defer cancel()
	if s.opts.AdminSocket != "" {
		beside.Go(func() {
			if admin = s.serveAdmin(ctx); admin != nil {
				cancel()
			}
		})
	}
	beside.Go(func() { s.RunLogouts(ctx) })
	beside.Go(func() {
		if err := s.ServeMetrics(ctx, strings.TrimSuffix(cfg.Socket, ".sock")+".metrics.sock"); err != nil {
			slog.Error("the counters are not served", "error", fmt.Sprintf("%T", err))
		}
	})
	err := rpc.Serve(ctx, cfg, s.handlers(cfg)...)
	cancel()
	// A signing that nobody waits for is not waited for either.
	s.signings.stop()
	beside.Wait()
	return errors.Join(err, admin)
}

// Check verifies the configuration session needs and its reach: the Boundary with a tenant, the token lifetimes and
// an upstream to sign in at. It returns the paths at fault.
func (s *Service) Check(ctx context.Context) []string {
	var bad []string
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		bad = append(bad, "boundary")
	} else if b.GetDefaultTenant() == "" || b.GetIssuer() == "" {
		bad = append(bad, "boundary.default_tenant")
	}
	if _, err := s.opts.Config.Lifetimes(ctx); err != nil {
		bad = append(bad, "token_lifetime")
	}
	if _, err := s.opts.Config.Upstream(ctx, s.opts.UpstreamName); err != nil {
		bad = append(bad, "upstream")
	}
	return bad
}

// unavailable is the error of a dependency that failed: session cannot answer, so it says so and fails closed. The
// cause is logged without any value of the request; the caller gets the code and a closed reason.
func unavailable(what string, cause error) error {
	slog.Error("dependency failed", "dependency", what, "code", connect.CodeOf(cause).String())
	if connect.CodeOf(cause) == connect.CodeDeadlineExceeded || connect.CodeOf(cause) == connect.CodeCanceled {
		return refusal.New(connect.CodeDeadlineExceeded, what, "")
	}
	return refusal.New(connect.CodeUnavailable, what, "")
}

// internal is a bug or an inconsistency inside session or its data: the caller learns nothing.
func internal(what string, cause error) error {
	slog.Error("internal error", "step", what, "error", fmt.Sprintf("%T", cause))
	return refusal.New(connect.CodeInternal, what, "")
}
