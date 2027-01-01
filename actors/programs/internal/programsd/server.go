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
	"net"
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
	// accept, when set, is how long a connection has to be accepted, in place of acceptTimeout. It is for tests.
	accept time.Duration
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

// mayServe says whether this build may serve a boundary: only one for development, however the port was opened. No real key may be
// behind it before the gate for real data on a board is passed (REQ-DEPLOY-047).
func mayServe(b *configv2alpha1.Boundary) error {
	if b.GetEnvironment() == developmentEnvironment {
		return nil
	}
	return fmt.Errorf("this build of programs serves only a boundary whose environment is %q: no real key may be behind it before the gate for real data on a board is passed (REQ-DEPLOY-047)", developmentEnvironment)
}

// Run serves until ctx ends. It returns an error when it cannot start: systemd handed over no port or another one, the Boundary
// cannot be read or is not one for this build, or the certificate is not valid now. The unit then tries again, and the port stays
// open meanwhile.
func (s *Server) Run(ctx context.Context, l Listen) error {
	if l.Missing() {
		return errors.New("programs needs an address, a certificate and its key")
	}
	port, err := l.open(fromSystemd())
	if err != nil {
		return err
	}
	bound, err := s.bind(ctx, l, port)
	if err != nil {
		_ = port.Close()
		return err
	}
	defer s.lines.Close()
	slog.Info("serving", "address", bound.Addr().String())
	return bound.Serve(ctx, "/", s.Handler())
}

// bind makes the listener over the port, once the Boundary says that the actor may serve it.
func (s *Server) bind(ctx context.Context, l Listen, port net.Listener) (*bound, error) {
	b, err := s.cfg.Boundary(ctx)
	if err != nil {
		return nil, fmt.Errorf("the Boundary cannot be read: %w", err)
	}
	if err := mayServe(b); err != nil {
		return nil, err
	}
	// net/http writes a line for each failed handshake to the standard logger. The journal has a handler of its own (kits/go/cli),
	// which does not write through that logger; with slog's default handler the two would wait for each other.
	log.SetOutput(limited{s.lines})
	return s.listen(l, port)
}

// Check names what would keep this actor from serving, by path and never by value. It does not look at the port: only the process
// that systemd starts gets it.
func (s *Server) Check(ctx context.Context, l Listen) []string {
	b, err := s.cfg.Boundary(ctx)
	if err != nil {
		return []string{"boundary"}
	}
	var bad []string
	if _, err := address(l.Address); err != nil && !l.OpenPort {
		bad = append(bad, "listen")
	}
	allowed := mayServe(b) == nil
	if !allowed {
		bad = append(bad, "boundary.environment")
	}
	if _, err := s.cfg.readTrust(ctx); err != nil && allowed {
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
