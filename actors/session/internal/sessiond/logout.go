package sessiond

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/egress"
	"sluis.id/kits/go/store"
)

// Back-channel logout (OpenID Connect Back-Channel Logout 1.0, ADR 0060).
//
// A chain that the person's sign-out ends, or that the reuse of a code or of a refresh token ends, leaves a LogoutDelivery
// item, written in the same batch as the delete of the chain, when its client declares a backchannel_logout_uri. Nothing
// else writes one: the client that revokes a token knows, a chain that expires ends at the client by the same limit, and a
// client learns at its refresh that a chain is dead.
//
// The loop (RunLogouts) delivers the items. A replica claims an item by a conditional update before it sends, so two
// replicas do not send one attempt; a replica that dies after its claim leaves the item to be claimed again when the claim
// has run out. A request never waits for the loop.
//
// The address and the answer of a client are in no log line and no record.

// The numbers of the delivery, all of them. An item lives 24 hours (ADR 0060: the human absolute limit). The wait after
// the n-th failed attempt is logoutFirstWait doubled n-1 times, at most logoutMaxWait, give or take a fifth: the
// logoutAttempts attempts then span about 11 hours (at most 14 with the jitter), so that a dead item is left to be seen
// for hours before it expires.
const (
	logoutTTL            = 24 * time.Hour
	logoutFirstWait      = 10 * time.Second
	logoutMaxWait        = time.Hour
	logoutAttempts       = 20
	logoutAttemptTimeout = 10 * time.Second // signing the token and the POST
	logoutClaim          = time.Minute      // how long a claimed item is left alone; longer than an attempt
	logoutDeadAtLeast    = time.Hour        // an item is given up no later than this before it expires
	logoutPoll           = 5 * time.Second  // how often the loop looks for due items when nothing wakes it
	logoutConcurrent     = 32               // attempts at one time in a replica
	logoutPerClient      = 4                // of them to one client, so that a slow client holds no more
	logoutTokenLifetime  = 2 * time.Minute  // the exp of a logout token (REQ-SESS-009)
	logoutAnswerRead     = 4 << 10          // how much of an answer is read, and thrown away
	logoutPage           = 100
)

// The states of a LogoutDelivery.
const (
	logoutPending = "pending"
	logoutDead    = "dead"
)

// logoutKind is the address segment of the kind LogoutDelivery.
const logoutKind = "logout-delivery"

// logoutTokenType is the typ header of a logout token (Back-Channel Logout 1.0 section 2.4).
const logoutTokenType = "logout+jwt" //nolint:gosec // a media type, not a credential

// metricLogoutDead counts the deliveries that this replica gave up: a client that may still have a session which ended
// here. It is what an alarm watches (REQ-SESS-021). It has no label: a client id is in the audit record.
const metricLogoutDead = "sluis_logout_dead_letter_total"

// logoutSender is what a replica holds of its deliveries in flight.
type logoutSender struct {
	mu       sync.Mutex
	items    map[string]string // sid to client, of the attempts in flight
	clients  map[string]int
	starved  bool // an item was left out for a limit: the next attempt to end wakes the loop
	wg       sync.WaitGroup
	wake     chan struct{}
	dead     atomic.Uint64
	timeout  time.Duration
	strict   *http.Client
	loopback *http.Client // for a development boundary
}

func newLogoutSender(timeout time.Duration) *logoutSender {
	if timeout <= 0 {
		timeout = logoutAttemptTimeout
	}
	return &logoutSender{
		items: map[string]string{}, clients: map[string]int{}, wake: make(chan struct{}, 1), timeout: timeout,
		strict: newLogoutClient(false, timeout), loopback: newLogoutClient(true, timeout),
	}
}

// newLogoutClient is the client of the logout calls. Its dialer checks the address after the name is resolved, on every
// connection (kits/go/egress: private addresses are reachable, because only the operator's configuration names the URI).
// A connection is not kept, so every attempt is checked. It follows no redirect and reads no proxy variable.
func newLogoutClient(development bool, timeout time.Duration) *http.Client {
	d := egress.Policy{Development: development, AllowPrivate: true}.Dialer(timeout)
	return &http.Client{
		Timeout:       timeout,
		Transport:     &http.Transport{Proxy: nil, DialContext: d.DialContext, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// acquire takes a place for one attempt; false when the item is in flight here already, or a limit is reached.
func (l *logoutSender) acquire(sid, client string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.items[sid]; ok {
		return false
	}
	if len(l.items) >= logoutConcurrent || l.clients[client] >= logoutPerClient {
		l.starved = true
		return false
	}
	l.items[sid] = client
	l.clients[client]++
	l.wg.Add(1)
	return true
}

func (l *logoutSender) release(sid string) {
	l.mu.Lock()
	client := l.items[sid]
	delete(l.items, sid)
	if l.clients[client]--; l.clients[client] <= 0 {
		delete(l.clients, client)
	}
	wake := l.starved
	l.starved = false
	l.mu.Unlock()
	if wake {
		l.poke()
	}
	l.wg.Done()
}

// poke wakes the loop. It never blocks.
func (l *logoutSender) poke() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// logoutNotice is the operation that writes the delivery of a chain that ends, nil when its client registered no address.
// When the declaration cannot be read it is written all the same: the loop reads the declaration again before each
// attempt and deletes what nobody asked for, so an outage costs an item too many and never one too few.
func (s *Service) logoutNotice(ctx context.Context, clientID, sid string, now time.Time) (*storev2alpha1.Operation, error) {
	cl, err := s.opts.Config.Client(ctx, clientID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, nil
	case err != nil:
		slog.Error("dependency failed", "dependency", "client", "code", connect.CodeOf(err).String())
	case cl.GetBackchannelLogoutUri() == "":
		return nil, nil
	}
	v, err := proto.MarshalOptions{Deterministic: true}.Marshal(&sessionv2alpha1.LogoutDelivery{
		ClientId: clientID, Sid: sid, State: logoutPending,
		NextAttempt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(logoutTTL)),
	})
	if err != nil {
		return nil, internal("logout_delivery", err)
	}
	return &storev2alpha1.Operation{
		Verb: storev2alpha1.Verb_CREATE, Address: &typev2alpha1.Address{Kind: logoutKind, Id: sid}, Value: v, Ttl: durationpb.New(logoutTTL),
	}, nil
}

// removeChain deletes a chain at the version (0 for any) and, in the same batch, writes the notice when there is one, so
// that no crash lies between the end of a session and what is owed for it (ADR 0060). The errors are those of the typed
// client: store.ErrVersion, store.ErrNotFound, and store.ErrExists when the notice is there already.
func (s *Service) removeChain(ctx context.Context, tenant, sid string, version uint64, grant []byte, notice *storev2alpha1.Operation) error {
	if notice == nil {
		return s.chains.Delete(ctx, tenant, sid, version, store.WithGrant(grant))
	}
	_, err := s.opts.Store.Write(ctx, connect.NewRequest(&storev2alpha1.WriteRequest{
		Operations: []*storev2alpha1.Operation{
			{Verb: storev2alpha1.Verb_DELETE, Address: &typev2alpha1.Address{Kind: chainKind, Tenant: tenant, Id: sid}, IfVersion: version},
			notice,
		},
		Grant: grant,
	}))
	switch connect.CodeOf(err) {
	case connect.CodeAborted:
		return fmt.Errorf("store delete: %w: %w", store.ErrVersion, err)
	case connect.CodeNotFound:
		return fmt.Errorf("store delete: %w: %w", store.ErrNotFound, err)
	case connect.CodeAlreadyExists:
		return fmt.Errorf("store delete: %w: %w", store.ErrExists, err)
	}
	if err != nil {
		return fmt.Errorf("store delete: %w", err)
	}
	s.out.poke()
	return nil
}

// RunLogouts delivers the logout tokens that are owed until ctx ends, and returns when the attempts in flight have ended.
func (s *Service) RunLogouts(ctx context.Context) {
	tick := time.NewTicker(logoutPoll)
	defer tick.Stop()
	defer s.out.wg.Wait()
	for {
		s.dispatchLogouts(ctx)
		select {
		case <-ctx.Done():
			return
		case <-s.out.wake:
		case <-tick.C:
		}
	}
}

// dispatchLogouts starts an attempt for each item that is due, within the limits. It does not wait for them.
func (s *Service) dispatchLogouts(ctx context.Context) {
	now := s.now()
	token := ""
	for ctx.Err() == nil {
		items, next, err := s.deliveries.List(ctx, "", store.PageSize(logoutPage), store.PageToken(token))
		if err != nil {
			slog.Error("dependency failed", "dependency", "store", "code", connect.CodeOf(err).String())
			return
		}
		for _, it := range items {
			v := it.Value
			if v.GetState() != logoutPending || now.Before(v.GetNextAttempt().AsTime()) || !s.out.acquire(it.ID, v.GetClientId()) {
				continue
			}
			go func() {
				defer s.out.release(it.ID)
				s.deliverLogout(ctx, it)
			}()
		}
		if token = next; token == "" {
			return
		}
	}
}

// The outcomes of one attempt.
type logoutOutcome int

const (
	logoutRetry   logoutOutcome = iota // no 2xx and no 400
	logoutDone                         // 2xx
	logoutRefused                      // 400: the client refused the token, and would refuse the next
	logoutUnsent                       // sluis could not make the token: the client was not asked
)

// deliverLogout makes one attempt for an item as it was listed.
func (s *Service) deliverLogout(ctx context.Context, it store.Item[*sessionv2alpha1.LogoutDelivery]) {
	v := it.Value
	cl, err := s.opts.Config.Client(ctx, v.GetClientId())
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.dropLogout(ctx, it.ID, it.Version)
		return
	case err != nil:
		// No attempt is counted for an outage of sluis's own.
		slog.Error("dependency failed", "dependency", "client", "code", connect.CodeOf(err).String())
		return
	case cl.GetBackchannelLogoutUri() == "":
		s.dropLogout(ctx, it.ID, it.Version)
		return
	}
	if v.GetAttempts() >= logoutAttempts {
		// The replica that made the last attempt died before it could say so.
		s.giveUpLogout(ctx, it.ID, it.Version, v, reasonLogoutExhausted)
		return
	}
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		slog.Error("dependency failed", "dependency", "boundary", "code", connect.CodeOf(err).String())
		return
	}
	claimed := proto.Clone(v).(*sessionv2alpha1.LogoutDelivery)
	claimed.Attempts++
	claimed.NextAttempt = timestamppb.New(s.now().Add(logoutClaim))
	version, ok := s.putLogout(ctx, it.ID, claimed, it.Version)
	if !ok {
		return // another replica has it, or it is gone
	}
	outcome := s.attemptLogout(ctx, b.GetIssuer(), b.GetEnvironment() == "development", cl.GetBackchannelLogoutUri(), claimed)
	if ctx.Err() != nil {
		return // this replica stops: the claim runs out and the attempt is made again
	}
	switch outcome {
	case logoutDone:
		s.dropLogout(ctx, it.ID, version)
		s.recordLogout(ctx, claimed, "")
	case logoutRefused:
		s.giveUpLogout(ctx, it.ID, version, claimed, reasonLogoutRefused)
	case logoutUnsent:
		// An outage of sluis's own (a node that waits to be unlocked, say) uses up no attempt of the client, however long it
		// lasts. The item is given up all the same in the last hour before it expires, so that it is counted.
		if s.now().Add(logoutClaim).After(claimed.GetExpiresAt().AsTime().Add(-logoutDeadAtLeast)) {
			s.giveUpLogout(ctx, it.ID, version, v, reasonLogoutExhausted)
			return
		}
		again := proto.Clone(v).(*sessionv2alpha1.LogoutDelivery)
		again.NextAttempt = claimed.GetNextAttempt()
		s.putLogout(ctx, it.ID, again, version)
	default:
		slog.Info("logout not delivered", "client_id", claimed.GetClientId(), "sid", claimed.GetSid(), "attempt", claimed.GetAttempts())
		next := s.now().Add(logoutWait(claimed.GetAttempts()))
		if claimed.GetAttempts() >= logoutAttempts || next.After(claimed.GetExpiresAt().AsTime().Add(-logoutDeadAtLeast)) {
			s.giveUpLogout(ctx, it.ID, version, claimed, reasonLogoutExhausted)
			return
		}
		again := proto.Clone(claimed).(*sessionv2alpha1.LogoutDelivery)
		again.NextAttempt = timestamppb.New(next)
		s.putLogout(ctx, it.ID, again, version)
	}
}

// logoutWait is the wait after the n-th failed attempt, with jitter.
func logoutWait(n uint32) time.Duration {
	d := logoutMaxWait
	if n >= 1 && n <= 20 {
		d = min(logoutFirstWait<<(n-1), logoutMaxWait)
	}
	return d*4/5 + rand.N(d*2/5) //nolint:gosec // jitter, not a secret
}

// attemptLogout signs a token of its own and posts it (Back-Channel Logout 1.0 section 2.5).
func (s *Service) attemptLogout(ctx context.Context, issuer string, development bool, uri string, v *sessionv2alpha1.LogoutDelivery) logoutOutcome {
	ctx, cancel := context.WithTimeout(ctx, s.out.timeout)
	defer cancel()
	// The floor of a URL is held again here, whatever loaded the declaration.
	if _, err := egress.CheckURL(uri, development); err != nil {
		return logoutRetry
	}
	jti, err := randomID()
	if err != nil {
		return logoutUnsent
	}
	body, err := logoutClaims(issuer, v.GetClientId(), v.GetSid(), jti, s.now())
	if err != nil {
		return logoutUnsent
	}
	token, err := s.sign(ctx, logoutTokenType, body)
	if err != nil {
		slog.Error("dependency failed", "dependency", "signer", "code", connect.CodeOf(err).String())
		return logoutUnsent
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	if err != nil {
		return logoutRetry
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := s.out.strict
	if development {
		client = s.out.loopback
	}
	// The URI is the operator's declaration, never a request's, and the dialer checks the address.
	res, err := client.Do(req)
	if err != nil {
		return logoutRetry // the error names the address, so it is not logged
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, logoutAnswerRead))
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return logoutDone
	case res.StatusCode == http.StatusBadRequest:
		return logoutRefused
	}
	return logoutRetry
}

// putLogout writes an item back at the version, keeping its end. ok is false when another writer moved it, or it is gone.
func (s *Service) putLogout(ctx context.Context, id string, v *sessionv2alpha1.LogoutDelivery, version uint64) (uint64, bool) {
	ttl := v.GetExpiresAt().AsTime().Sub(s.now())
	if ttl <= 0 {
		return 0, false
	}
	it, err := s.deliveries.Update(ctx, "", id, v, version, store.WithTTL(ttl))
	if err != nil {
		if !errors.Is(err, store.ErrVersion) && !errors.Is(err, store.ErrNotFound) {
			slog.Error("dependency failed", "dependency", "store", "code", connect.CodeOf(err).String())
		}
		return 0, false
	}
	return it.Version, true
}

func (s *Service) dropLogout(ctx context.Context, id string, version uint64) {
	err := s.deliveries.Delete(ctx, "", id, version)
	if err != nil && !errors.Is(err, store.ErrVersion) && !errors.Is(err, store.ErrNotFound) {
		slog.Error("dependency failed", "dependency", "store", "code", connect.CodeOf(err).String())
	}
}

// giveUpLogout marks the item dead, records it and counts it, once: only the replica whose write succeeds does. The item
// stays until it expires, so that an operator can find it.
func (s *Service) giveUpLogout(ctx context.Context, id string, version uint64, v *sessionv2alpha1.LogoutDelivery, reason string) {
	dead := proto.Clone(v).(*sessionv2alpha1.LogoutDelivery)
	dead.State = logoutDead
	if _, ok := s.putLogout(ctx, id, dead, version); !ok {
		return
	}
	s.out.dead.Add(1)
	slog.Error("logout given up", "client_id", v.GetClientId(), "sid", v.GetSid(), "reason", reason)
	s.recordLogout(ctx, v, reason)
}

// recordLogout writes the audit record of a delivery, best effort and counted: the call to the client has been made.
func (s *Service) recordLogout(ctx context.Context, v *sessionv2alpha1.LogoutDelivery, reason string) {
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		slog.Error("audit emit failed", "action", actionLogoutDelivery.Name)
		return
	}
	s.emit(ctx, audited{
		action: actionLogoutDelivery, tenant: b.GetDefaultTenant(), subject: clientSubject(b.GetDefaultTenant(), v.GetClientId()),
		reason: reason, sluis: map[string]any{"client_id": v.GetClientId(), "sid": v.GetSid(), "attempts": int64(v.GetAttempts())},
	})
}

// Metrics is the Prometheus text exposition (format 0.0.4) of the counters of session.
func (s *Service) Metrics() string {
	return fmt.Sprintf("# HELP %[1]s Back-channel logout deliveries that were given up: the client may still hold a session that ended.\n"+
		"# TYPE %[1]s counter\n%[1]s %[2]d\n", metricLogoutDead, s.out.dead.Load())
}

// ServeMetrics serves /metrics on a socket of mode 0600 until ctx ends: the actor itself and root on the node read it, as
// with the counters of key@.
func (s *Service) ServeMetrics(ctx context.Context, path string) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("sessiond: %q exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	// The socket is made under a temporary name, given its mode and renamed, so that it is never reachable with a wider one.
	tmp := path + "~"
	_ = os.Remove(tmp)
	ln, err := net.Listen("unix", tmp)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close(); _ = os.Remove(path) }()
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = io.WriteString(w, s.Metrics())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
