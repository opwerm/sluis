package mintd

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	integrationv2alpha1 "sluis.id/gen/go/sluis/integration/v2alpha1"
	"sluis.id/gen/go/sluis/integration/v2alpha1/integrationv2alpha1connect"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/rpc"
	"sluis.id/kits/go/store"
)

// Actor is the registry name of this actor.
const Actor = "adapter-cloudflare"

// policyMint is the action of a grant that lets this adapter hand out a key.
const policyMint = "credential.mint"

// The life of a key: what a target that names none gets, and the bounds that no target and no limit may pass, checked again here.
const (
	defaultLife = time.Hour
	minLife     = 15 * time.Minute
	maxLife     = 12 * time.Hour
)

// maxGrantAge is the longest life of a grant. A grant that is older than this, or from the future, begins no key.
const maxGrantAge = time.Minute

// The reasons of a refusal, each with its one Connect code.
const (
	reasonGrant  = "grant"  // permission_denied: the grant is not for this adapter, this boundary, this action or this target
	reasonTarget = "target" // not_found: the installation has no such target
	reasonStore  = "store"  // unavailable
	reasonKey    = "key"    // unavailable: key@ did not answer
	reasonParent = "parent" // unavailable: the target's parent key is not there, or is no key
	reasonAudit  = "audit"  // unavailable: the fact was not accepted, so no key is given
)

// Options are what a Service needs.
type Options struct {
	Boundary string
	Config   *Config
	Keys     keyv2alpha1connect.KeyServiceClient
	Audit    *audit.Emitter
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Service is the credential minter contract for R2.
type Service struct {
	integrationv2alpha1connect.UnimplementedCredentialMinterServiceHandler
	opts Options
}

// New returns the service.
func New(o Options) (*Service, error) {
	if o.Boundary == "" || o.Config == nil || o.Keys == nil || o.Audit == nil {
		return nil, errors.New("mintd: Boundary, Config, Keys and Audit are required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{opts: o}, nil
}

// ServerConfig is the configuration of the server on socket. Mode 0660 lets the group of the process, to which exchange belongs,
// connect; the kit checks the caller against the call graph.
func (s *Service) ServerConfig(socket string) rpc.ServerConfig {
	return rpc.ServerConfig{Actor: Actor, Boundary: s.opts.Boundary, Socket: socket, Mode: 0o660}
}

// Handler returns the handler of the contract under cfg's interceptor.
func (s *Service) Handler(cfg rpc.ServerConfig) rpc.Handler {
	path, h := integrationv2alpha1connect.NewCredentialMinterServiceHandler(s, rpc.HandlerOptions(cfg)...)
	return rpc.Handler{Path: path, H: h}
}

// Serve serves the contract on socket until ctx ends.
func (s *Service) Serve(ctx context.Context, socket string) error {
	cfg := s.ServerConfig(socket)
	return rpc.Serve(ctx, cfg, s.Handler(cfg))
}

// made is what a call has learned, for its record.
type made struct {
	grant  *typev2alpha1.Grant
	target *configv2alpha1.InstallationMinterTarget
	key    key
}

// Mint signs a key for the target of the grant (ADR 0107). The caller says which target it asks for, and the grant says which one
// policy allowed: the two must be one.
//
// The key begins when policy decided, and not when it is signed. So a grant that is used a second time gives the same key again,
// with the same end, and no marker of a spent grant is needed.
func (s *Service) Mint(ctx context.Context, req *connect.Request[integrationv2alpha1.MintRequest]) (*connect.Response[integrationv2alpha1.MintResponse], error) {
	m := &made{}
	err := s.mint(ctx, req.Msg, m)
	if aerr := s.audit(ctx, m, err); aerr != nil && err == nil {
		return nil, aerr // a key whose fact was not accepted does not leave the adapter
	}
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&integrationv2alpha1.MintResponse{
		AccessKeyId: m.key.id, SecretAccessKey: m.key.secret, SessionToken: m.key.session, ExpiresAt: timestamppb.New(m.key.expires),
	}), nil
}

func (s *Service) mint(ctx context.Context, r *integrationv2alpha1.MintRequest, m *made) error {
	res, err := s.opts.Keys.OpenGrant(ctx, connect.NewRequest(&keyv2alpha1.OpenGrantRequest{SealedGrant: r.GetSealedGrant()}))
	if err != nil {
		switch connect.CodeOf(err) {
		case connect.CodePermissionDenied, connect.CodeFailedPrecondition, connect.CodeInvalidArgument:
			return refusal.New(connect.CodePermissionDenied, reasonGrant, "sealed_grant")
		}
		slog.Error("adapter-cloudflare: key@ did not open the grant", "code", connect.CodeOf(err).String())
		return refusal.New(connect.CodeUnavailable, reasonKey, "")
	}
	g := res.Msg.GetGrant()
	if path := s.unfit(g, r.GetTarget()); path != "" {
		return refusal.New(connect.CodePermissionDenied, reasonGrant, path)
	}
	m.grant = g
	t, err := s.opts.Config.target(ctx, g.GetMintTarget())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return refusal.New(connect.CodeNotFound, reasonTarget, "target")
	case err != nil:
		slog.Error("adapter-cloudflare: the target could not be read", "target", g.GetMintTarget())
		return refusal.New(connect.CodeUnavailable, reasonStore, "")
	}
	m.target = t
	if m.target.GetR2() == nil {
		return refusal.New(connect.CodeNotFound, reasonTarget, "target")
	}
	life := defaultLife
	if d := m.target.GetLifetime(); d != nil {
		life = d.AsDuration()
	}
	if life < minLife || life > maxLife {
		return refusal.New(connect.CodeUnavailable, reasonTarget, "lifetime")
	}
	parent, err := s.opts.Config.parent(ctx, m.target.GetR2().GetParent())
	switch {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, errParent):
		slog.Error("adapter-cloudflare: the target has no usable parent key", "target", g.GetMintTarget(), "missing", errors.Is(err, store.ErrNotFound))
		return refusal.New(connect.CodeUnavailable, reasonParent, "")
	case err != nil:
		slog.Error("adapter-cloudflare: the parent key could not be read", "target", g.GetMintTarget())
		return refusal.New(connect.CodeUnavailable, reasonStore, "")
	}
	m.key, err = sign(parent, m.target.GetR2(), g.GetIssuedAt().AsTime(), life)
	if err != nil {
		return refusal.New(connect.CodeUnavailable, reasonTarget, "r2")
	}
	return nil
}

// unfit names the first member of the grant that does not let this adapter sign for the target, or is empty.
func (s *Service) unfit(g *typev2alpha1.Grant, target string) string {
	now, issued := s.opts.Now(), g.GetIssuedAt().AsTime()
	switch {
	case g.GetHolder() != Actor:
		return "holder"
	case g.GetBoundary() != s.opts.Boundary:
		return "boundary"
	case g.GetAction() != policyMint:
		return "action"
	case target == "" || g.GetMintTarget() != target:
		return "target"
	// A grant for a target names nothing else; key@ seals no other, and this asks again.
	case len(g.GetStoreVerbs()) > 0 || len(g.GetKeyOps()) > 0 || len(g.GetStores()) > 0 || len(g.GetTenants()) > 0 ||
		len(g.GetProgramKeys()) > 0:
		return "rights"
	case g.GetIssuedAt() == nil || issued.After(now.Add(maxGrantAge)) || issued.Before(now.Add(-maxGrantAge)):
		return "issued_at"
	}
	return ""
}

// Check verifies that the targets can be read. It runs every few seconds, so it fetches no parent key: a request reports one that
// is missing.
func (s *Service) Check(ctx context.Context) []string {
	if err := s.opts.Config.readable(ctx); err != nil {
		return []string{"minter_targets"}
	}
	return nil
}
