package keyd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/kits/go/registry"
	"sluis.id/kits/go/rpc"
)

// socketName is the socket in a caller's directory.
const socketName = "key.sock"

// sweepEvery is how often expired data keys are wiped.
const sweepEvery = time.Minute

// Run starts key@ and serves until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	if err := s.Init(ctx); err != nil {
		return err
	}
	return s.Serve(ctx)
}

// Serve serves KeyService at <run-dir>/<caller>/key.sock for every caller of key@ in the registry, each socket
// with its own exact-caller check (ADR 0006, "Exclusive card access": the caller is also checked by peer uid, per
// socket) and mode 0660, and KeyAdminService at <run-dir>/admin.sock for root (admin.go). It runs the rewrap pass at start and every period, and wipes expired data keys. It
// returns when ctx ends or a socket fails.
func (s *Server) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.runCtx.Store(&ctx)
	// A Serve that follows another one (a test, a restart in the same process) starts with limiters that are open; the one that
	// ended left them closed, so that a refusal after it is a fact on its own and not a count that nobody reports.
	if s.refusals.Load().isClosed() {
		s.refusals.Store(s.newRefusalLimiters())
	}

	if err := s.rewrapKnown(ctx); err != nil {
		slog.Warn("rewrap pass failed", "err", err)
	}

	callers := registry.CallersOf("key")
	errc := make(chan error, len(callers)+1)
	var wg sync.WaitGroup
	for _, caller := range callers {
		cfg := rpc.ServerConfig{
			Actor: "key", Boundary: s.cfg.Boundary,
			Socket: filepath.Join(s.cfg.RunDir, caller, socketName),
			Mode:   0o660,
			Allow:  rpc.ExactCaller(caller),
			// A call the guard refuses never reaches a handler, so the handlers cannot audit it: the refusal of a peer
			// that is not the caller of this socket is an audit fact like every other refusal of key@ (REQ-KEYS-031).
			OnRefused:    func(r rpc.Refused) { s.auditTransportRefusal(ctx, caller, r) },
			RefusalBurst: s.cfg.RefusalBurst, RefusalWindow: s.cfg.RefusalWindow, RefusalHourly: s.cfg.RefusalHourly, RefusalTotal: s.cfg.RefusalTotal,
		}
		if s.serverConfig != nil {
			cfg = s.serverConfig(cfg)
		}
		path, h := keyv2alpha1connect.NewKeyServiceHandler(s, rpc.HandlerOptions(cfg)...)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := rpc.Serve(ctx, cfg, rpc.Handler{Path: path, H: s.undecodable(h)}); err != nil {
				errc <- fmt.Errorf("socket of %s: %w", caller, err)
			}
		}()
	}
	wg.Add(3)
	go func() {
		defer wg.Done()
		s.rewrapLoop(ctx)
	}()
	go func() {
		defer wg.Done()
		if err := s.serveAdmin(ctx); err != nil {
			errc <- err
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.background(ctx)
	}()
	go func() {
		defer wg.Done()
		s.pinLoops(ctx)
	}()

	var err error
	select {
	case err = <-errc:
		cancel()
	case <-ctx.Done():
	}
	wg.Wait()
	// The opens of keys that are still under way are the server's, not their callers': they end with ctx, and are waited for
	// before the cache is wiped, or one would put its key back after the wipe. No flight starts after this.
	s.endFlights()
	// What the limiters still count is reported before the process goes (the guards close theirs as their servers stop). The
	// registry stays, closed: a handler that notes a refusal from now on gets a limiter that reports it as a fact on its own.
	s.refusals.Load().close()
	s.cache.close()
	return err
}

// rewrapLoop runs a full rewrap pass every period until ctx ends. It has a goroutine of its own, because a pass is paced
// and must not hold back the sweep of the cache or the reload of the revocations.
func (s *Server) rewrapLoop(ctx context.Context) {
	every := s.cfg.RewrapEvery
	if every <= 0 {
		every = DefaultRewrapEvery
	}
	rewrap := time.NewTicker(every)
	defer rewrap.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-rewrap.C:
			if err := s.Rewrap(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("rewrap pass failed", "err", err)
			}
		}
	}
}

// background runs the cache sweep and the reload of the revocations until ctx ends.
func (s *Server) background(ctx context.Context) {
	reloadEvery := s.cfg.ReloadEvery
	if reloadEvery <= 0 {
		reloadEvery = DefaultReloadEvery
	}
	sweep := time.NewTicker(sweepEvery)
	reload := time.NewTicker(reloadEvery)
	defer sweep.Stop()
	defer reload.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-reload.C:
			// A refusal is audited once by the reload itself; what is left here is a source that cannot be read, or a store@.
			var rj *declReject
			if err := s.ReloadRevocations(ctx); err != nil && !errors.As(err, &rj) {
				slog.Warn("the key revocation declaration of the source was not applied", "err", err)
			}
		case <-sweep.C:
			s.cache.sweep()
		}
	}
}
