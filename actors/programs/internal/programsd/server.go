// Package programsd is programs: it seals and opens values for programs outside sluis, under keys that sluis keeps for them
// (ADR 0093, ADR 0110). It serves Seal, Open and Capabilities of atoom's seal contract over TLS to Kubernetes workloads that show
// a ServiceAccount token.
//
// It holds no key and no credential at rest. Every opened value passes through its memory once: it is cleared when the answer is
// written, as far as Go allows, and is in no log, no error and no record.
package programsd

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/gen/go/sluis/policy/v2alpha1/policyv2alpha1connect"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/rpc"
)

// Actor is the registry name of this actor.
const Actor = "programs"

// Options are what a Server is made of.
type Options struct {
	Config *Config
	Policy policyv2alpha1connect.PolicyServiceClient
	Keys   keyv2alpha1connect.KeyServiceClient
	Audit  *audit.Emitter
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Server answers programs.
type Server struct {
	cfg    *Config
	policy policyv2alpha1connect.PolicyServiceClient
	keys   keyv2alpha1connect.KeyServiceClient
	audit  *audit.Emitter
	auth   *Authenticator
	limits *limits
	lines  *rpc.Limiter
}

// New returns a server.
func New(o Options) (*Server, error) {
	if o.Config == nil || o.Policy == nil || o.Keys == nil || o.Audit == nil {
		return nil, errors.New("programs needs the store, policy, key@ and the audit transport")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Server{
		cfg: o.Config, policy: o.Policy, keys: o.Keys, audit: o.Audit,
		auth: &Authenticator{cfg: o.Config, now: o.Now}, limits: newLimits(o.Now), lines: newLogLimiter(),
	}, nil
}

// Handler is what a caller with a good token reaches. No answer is compressed: how long a compressed answer is tells something
// about what is in it.
func (s *Server) Handler() http.Handler {
	_, h := sealv1alpha1connect.NewSealServiceHandler(service{s: s},
		connect.WithCompression("gzip", nil, nil),
		connect.WithInterceptors(connect.UnaryInterceptorFunc(s.onlyServed)),
	)
	return s.gate(h)
}

// mayListen says whether this build may serve a boundary. It binds its port itself, so its unit has a network, and a flaw in it
// could send an opened key to anybody. ADR 0110 wants the port from systemd and a unit without a network before it holds a real key,
// and that waits for a listener of atoom that takes an open port.
func mayListen(b *configv2alpha1.Boundary) error {
	if b.GetEnvironment() == developmentEnvironment {
		return nil
	}
	return fmt.Errorf("this build of programs serves only a boundary whose environment is %q: it opens its port itself, so its unit has a network of its own, and no real key may be behind it until systemd hands the port over (ADR 0110)", developmentEnvironment)
}

// Run serves until ctx ends. It returns an error when it cannot start: the Boundary cannot be read or is not one for this
// build, the certificate is not valid now, or the address is taken. The unit then tries again.
func (s *Server) Run(ctx context.Context, l Listen) error {
	b, err := s.cfg.Boundary(ctx)
	if err != nil {
		return fmt.Errorf("the Boundary cannot be read: %w", err)
	}
	if err := mayListen(b); err != nil {
		return err
	}
	// net/http writes a line for each failed handshake to the standard logger. The journal has a handler of its own (kits/go/cli),
	// which does not write through that logger; with slog's default handler the two would wait for each other.
	log.SetOutput(limited{s.lines})
	bound, err := listen(l, s.auth, s.lines)
	if err != nil {
		return err
	}
	defer s.lines.Close()
	slog.Info("serving", "address", bound.Addr().String())
	return bound.Serve(ctx, "/", s.Handler())
}

// Check names what would keep this actor from serving, by path and never by value.
func (s *Server) Check(ctx context.Context, l Listen) []string {
	b, err := s.cfg.Boundary(ctx)
	if err != nil {
		return []string{"boundary"}
	}
	var bad []string
	if mayListen(b) != nil {
		bad = append(bad, "boundary.environment")
	}
	if _, err := s.cfg.readTrust(ctx); err != nil && mayListen(b) == nil {
		slog.Error("the clusters cannot be used", causeOf(err)...)
		bad = append(bad, "program_trust")
	}
	if _, err := s.cfg.identities(ctx); err != nil {
		bad = append(bad, "program_keys")
	}
	if !l.certificateOK(time.Now()) {
		bad = append(bad, "tls_certificate")
	}
	return bad
}

// places are the functions and lines of the stack above a panic, without the values of any argument.
func places() string {
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(4, pcs)])
	var out []string
	for {
		f, more := frames.Next()
		if strings.Contains(f.Function, "programsd") {
			out = append(out, f.Function+":"+strconv.Itoa(f.Line))
		}
		if !more || len(out) == 8 {
			return strings.Join(out, " ")
		}
	}
}
