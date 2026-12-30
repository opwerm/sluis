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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1alpha1 "atoom.id/common/gen/atoom/common/v1alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/egress"
	"sluis.id/kits/go/store"
)

// Back-channel logout (OpenID Connect Back-Channel Logout 1.0, ADR 0060, ADR 0108).
//
// A chain that a sign-out, an operator, or the reuse of a code or of a refresh token ends, leaves a LogoutDelivery item,
// written in the same batch as the delete of the chain. The item is pending when its client declares a
// backchannel_logout_uri, and untold when it declares none. A chain that the end of its sign-in did not reach leaves one at its
// first refresh, which is refused: with its delete, or alone when policy refuses the person and so gives no grant to delete with
// (tellSignedOut). Nothing else writes one: the client that revokes a token knows, a chain that expires ends at the client by the
// same limit, and a refresh that policy refuses under a sign-in that is there ends nothing. An agent session leaves none at a
// client without an address: it is no session at a program.
//
// A browser sign-in that ran out is gone from the store as one that was ended is, and a chain does not say when its sign-in was to
// end. So a chain that lives longer than its sign-in, because session_absolute was raised in between, is told as after a sign-out.
//
// The loop (RunLogouts) delivers what is pending. A replica claims an item by a conditional update before it sends, so two
// replicas do not send one attempt; a replica that dies after its claim leaves the item to be claimed again when the claim
// has run out. A request never waits for the loop.
//
// An item stays until 24 hours after the end of its session, whatever became of it, so that an operator can see which
// programs were told (logouts.go). The loop does not read what is finished: it lists by the index by_state. Every write gives
// an item its indexes again, because store@ replaces them all at each write. A replica of a version before the indexes writes
// items without them, and takes them away from an item that it claims; it keeps the fields that it does not know. So
// each replica reads every item once when it starts and every logoutFullPass after that, and sooner while it knows of a
// pending item without an index. The older replica lists every item and skips the states that it does not know.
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
	logoutFullPass       = 5 * time.Minute  // how often it reads every item, and not only those the index calls pending
	logoutConcurrent     = 32               // attempts at one time in a replica
	logoutPerClient      = 4                // of them to one client, so that a slow client holds no more
	logoutTokenLifetime  = 2 * time.Minute  // the exp of a logout token (REQ-SESS-009)
	logoutAnswerRead     = 4 << 10          // how much of an answer is read, and thrown away
	logoutPage           = 100
)

// The states of a LogoutDelivery. Every one but pending is the end: such an item is never sent again.
const (
	logoutPending = "pending"
	logoutDone    = "done"   // the client answered with success
	logoutUntold  = "untold" // the client declares no address
	logoutDead    = "dead"   // the client refused, or never answered
)

// indexByState is the index that the loop reads by; its value is the state.
const indexByState = "by_state"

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
	starved  bool      // an item was left out for a limit: the next attempt to end wakes the loop
	fullAt   time.Time // when the loop reads every item again; zero at the start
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

// logoutPerson is what the notice of a chain that ends says about whose it was.
type logoutPerson struct {
	index []byte // the person's by_subject value of a BrowserSession; nil when key@ could not make it
	agent bool   // an agent held the chain
}

// logoutIndex names the person of a delivery: the keyed hash under which their browser sessions are found. Without key@ there
// is none, and the end of a session does not wait for it: the client is told all the same, and the item is in no list.
func (s *Service) logoutIndex(ctx context.Context, subject string) []byte {
	ix, err := s.sessionSubjectIndex(ctx, subject)
	if err != nil {
		return nil // logged where it failed
	}
	return ix
}

// logoutIndexes are the index entries of an item, which every write of it gives again.
func logoutIndexes(v *sessionv2alpha1.LogoutDelivery) []*commonv1alpha1.IndexEntry {
	out := []*commonv1alpha1.IndexEntry{{Name: indexByState, Value: []byte(v.GetState())}}
	if len(v.GetPersonIndex()) > 0 {
		out = append(out, &commonv1alpha1.IndexEntry{Name: indexBySubject, Value: v.GetPersonIndex()})
	}
	return out
}

// logoutNotice is the operation that writes the delivery of a chain that ends: pending when its client declares an address,
// and untold when it declares none. For an agent session at a client with no address it is nil. When the declaration cannot be
// read the item is pending: the loop reads the declaration again before each attempt, so an outage never leaves a client untold
// that has an address.
func (s *Service) logoutNotice(ctx context.Context, tenant, clientID, sid string, p logoutPerson, now time.Time) (*storev2alpha1.Operation, error) {
	d := &sessionv2alpha1.LogoutDelivery{
		ClientId: clientID, Sid: sid, Tenant: tenant, PersonIndex: p.index, State: logoutPending,
		NextAttempt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(logoutTTL)),
	}
	cl, err := s.opts.Config.Client(ctx, clientID)
	switch {
	case err != nil && !errors.Is(err, store.ErrNotFound):
		slog.Error("dependency failed", "dependency", "client", "code", connect.CodeOf(err).String())
	case err != nil || cl.GetBackchannelLogoutUri() == "":
		if p.agent {
			return nil, nil
		}
		d.State, d.NextAttempt, d.DecidedAt = logoutUntold, nil, timestamppb.New(now)
	}
	v, err := proto.MarshalOptions{Deterministic: true}.Marshal(d)
	if err != nil {
		return nil, internal("logout_delivery", err)
	}
	return &storev2alpha1.Operation{
		Verb: storev2alpha1.Verb_CREATE, Address: &typev2alpha1.Address{Kind: logoutKind, Id: sid}, Value: v, Ttl: durationpb.New(logoutTTL),
		Indexes: logoutIndexes(d),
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

// tellSignedOut writes the notice of a chain whose sign-in has ended and that policy gives no grant to delete, because it refuses
// the person: store@ takes a delete of a chain with a grant alone. The chain stays until it expires, an operator ends it, or the
// person is allowed again and it is refreshed. It renews no more, and none of these tells the client again while the notice is kept.
func (s *Service) tellSignedOut(ctx context.Context, tc *tokenCtx, sid string, chain *sessionv2alpha1.SessionChain) error {
	notice, err := s.logoutNotice(ctx, tc.tenant, tc.client.GetId(), sid, logoutPerson{index: s.logoutIndex(ctx, chain.GetSubject())}, tc.now)
	if err != nil {
		return err
	}
	_, err = s.opts.Store.Write(ctx, connect.NewRequest(&storev2alpha1.WriteRequest{Operations: []*storev2alpha1.Operation{notice}}))
	switch {
	case connect.CodeOf(err) == connect.CodeAlreadyExists:
		return nil
	case err != nil:
		return unavailable("store", err)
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

// logoutItem is a LogoutDelivery as a listing found it. indexed says that the listing by state finds it.
type logoutItem struct {
	id      string
	version uint64
	v       *sessionv2alpha1.LogoutDelivery
	indexed bool
}

// logoutItems reads one page of the items: those that the index maps to the value, or every one without an index.
func (s *Service) logoutItems(ctx context.Context, req *storev2alpha1.ListRequest) ([]logoutItem, string, error) {
	req.Kind = logoutKind
	res, err := s.opts.Store.List(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, "", err
	}
	out := make([]logoutItem, 0, len(res.Msg.GetItems()))
	for _, it := range res.Msg.GetItems() {
		v := &sessionv2alpha1.LogoutDelivery{}
		if err := proto.Unmarshal(it.GetValue(), v); err != nil {
			_ = internal("logout_delivery", err) // Logged here; one item that cannot be read does not stop the others.
			continue
		}
		out = append(out, logoutItem{
			id: it.GetAddress().GetId(), version: it.GetVersion(), v: v,
			indexed: slices.ContainsFunc(it.GetIndexes(), func(e *commonv1alpha1.IndexEntry) bool { return e.GetName() == indexByState }),
		})
	}
	return out, res.Msg.GetNextPageToken(), nil
}

// dispatchLogouts starts an attempt for each item that is due, within the limits. It does not wait for them. It reads what the
// index calls pending, and when a full pass is due every item.
func (s *Service) dispatchLogouts(ctx context.Context) {
	now := s.now()
	full := !now.Before(s.out.fullAt)
	nextFull := now.Add(logoutFullPass)
	token := ""
	for ctx.Err() == nil {
		req := &storev2alpha1.ListRequest{PageSize: logoutPage, PageToken: token}
		if !full {
			req.Index, req.IndexValue = indexByState, []byte(logoutPending)
		}
		items, next, err := s.logoutItems(ctx, req)
		if err != nil {
			slog.Error("dependency failed", "dependency", "store", "code", connect.CodeOf(err).String())
			return
		}
		for _, it := range items {
			due := it.v.GetNextAttempt().AsTime()
			switch {
			case it.v.GetState() != logoutPending:
				// An older replica gave it up and wrote it without the index that names its person.
				if !it.indexed && len(it.v.GetPersonIndex()) > 0 {
					s.putLogout(ctx, it.id, it.v, it.version)
				}
				continue
			case !it.indexed:
				// Only a full pass finds it, until an attempt writes it back with its index. It is not written before that: a
				// replica that has claimed it writes the outcome at the version of its claim.
				if again := now.Add(logoutPoll); due.Before(again) {
					nextFull = again
				} else if due.Before(nextFull) {
					nextFull = due
				}
			}
			if now.Before(due) || !s.out.acquire(it.id, it.v.GetClientId()) {
				continue
			}
			go func() {
				defer s.out.release(it.id)
				s.deliverLogout(ctx, it)
			}()
		}
		if token = next; token == "" {
			if full {
				s.out.fullAt = nextFull
			}
			return
		}
	}
}

// The outcomes of one attempt.
type logoutOutcome int

const (
	logoutRetry   logoutOutcome = iota // no 2xx and no 400
	logoutTaken                        // 2xx
	logoutRefused                      // 400: the client refused the token, and would refuse the next
	logoutUnsent                       // sluis could not make the token: the client was not asked
)

// deliverLogout makes one attempt for an item as it was listed.
func (s *Service) deliverLogout(ctx context.Context, it logoutItem) {
	v := it.v
	cl, err := s.opts.Config.Client(ctx, v.GetClientId())
	switch {
	case err != nil && !errors.Is(err, store.ErrNotFound):
		// No attempt is counted for an outage of sluis's own.
		slog.Error("dependency failed", "dependency", "client", "code", connect.CodeOf(err).String())
		return
	case err != nil || cl.GetBackchannelLogoutUri() == "":
		// The client declares no address any more. That is no alarm: the configuration says so.
		s.decideLogout(ctx, it.id, it.version, v, logoutUntold)
		return
	}
	if v.GetAttempts() >= logoutAttempts {
		// The replica that made the last attempt died before it could say so.
		s.giveUpLogout(ctx, it.id, it.version, v, reasonLogoutExhausted)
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
	version, ok := s.putLogout(ctx, it.id, claimed, it.version)
	if !ok {
		return // another replica has it, or it is gone
	}
	outcome := s.attemptLogout(ctx, b.GetIssuer(), b.GetEnvironment() == "development", cl.GetBackchannelLogoutUri(), claimed)
	if ctx.Err() != nil {
		return // this replica stops: the claim runs out and the attempt is made again
	}
	switch outcome {
	case logoutTaken:
		s.decideLogout(ctx, it.id, version, claimed, logoutDone)
		s.recordLogout(ctx, claimed, "")
	case logoutRefused:
		s.giveUpLogout(ctx, it.id, version, claimed, reasonLogoutRefused)
	case logoutUnsent:
		// An outage of sluis's own (a node that waits to be unlocked, say) uses up no attempt of the client, however long it
		// lasts. The item is given up all the same in the last hour before it expires, so that it is counted.
		if s.now().Add(logoutClaim).After(claimed.GetExpiresAt().AsTime().Add(-logoutDeadAtLeast)) {
			s.giveUpLogout(ctx, it.id, version, v, reasonLogoutExhausted)
			return
		}
		again := proto.Clone(v).(*sessionv2alpha1.LogoutDelivery)
		again.NextAttempt = claimed.GetNextAttempt()
		s.putLogout(ctx, it.id, again, version)
	default:
		slog.Info("logout not delivered", "client_id", claimed.GetClientId(), "sid", claimed.GetSid(), "attempt", claimed.GetAttempts())
		next := s.now().Add(logoutWait(claimed.GetAttempts()))
		if claimed.GetAttempts() >= logoutAttempts || next.After(claimed.GetExpiresAt().AsTime().Add(-logoutDeadAtLeast)) {
			s.giveUpLogout(ctx, it.id, version, claimed, reasonLogoutExhausted)
			return
		}
		again := proto.Clone(claimed).(*sessionv2alpha1.LogoutDelivery)
		again.NextAttempt = timestamppb.New(next)
		s.putLogout(ctx, it.id, again, version)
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
		return logoutTaken
	case res.StatusCode == http.StatusBadRequest:
		return logoutRefused
	}
	return logoutRetry
}

// putLogout writes an item back at the version, keeping its end and giving it its indexes. ok is false when another writer
// moved it, or it is gone.
func (s *Service) putLogout(ctx context.Context, id string, v *sessionv2alpha1.LogoutDelivery, version uint64) (uint64, bool) {
	ttl := v.GetExpiresAt().AsTime().Sub(s.now())
	if ttl <= 0 {
		return 0, false
	}
	opts := []store.WriteOption{store.WithTTL(ttl)}
	for _, e := range logoutIndexes(v) {
		opts = append(opts, store.WithIndex(e.GetName(), e.GetValue()))
	}
	it, err := s.deliveries.Update(ctx, "", id, v, version, opts...)
	if err != nil {
		if !errors.Is(err, store.ErrVersion) && !errors.Is(err, store.ErrNotFound) {
			slog.Error("dependency failed", "dependency", "store", "code", connect.CodeOf(err).String())
		}
		return 0, false
	}
	return it.Version, true
}

// decideLogout writes the end of a delivery: its state, and when that was. The item stays until it expires, so that an
// operator can find it. False when another writer moved it.
func (s *Service) decideLogout(ctx context.Context, id string, version uint64, v *sessionv2alpha1.LogoutDelivery, state string) bool {
	end := proto.Clone(v).(*sessionv2alpha1.LogoutDelivery)
	end.State, end.NextAttempt, end.DecidedAt = state, nil, timestamppb.New(s.now())
	_, ok := s.putLogout(ctx, id, end, version)
	return ok
}

// giveUpLogout marks the item dead, records it and counts it, once: only the replica whose write succeeds does.
func (s *Service) giveUpLogout(ctx context.Context, id string, version uint64, v *sessionv2alpha1.LogoutDelivery, reason string) {
	if !s.decideLogout(ctx, id, version, v, logoutDead) {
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
