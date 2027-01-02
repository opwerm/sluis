// Package keyd is key@: it holds a boundary's keys (ADR 0006). It seals, opens, signs and makes keyed hashes
// after three checks on every call: who the caller is (the transport), the caller's rule for the purpose and the
// operation (the registry), and the grant where D-5 of the plan requires one.
//
// Data keys are made here, in software, and kept only wrapped, as DataKeyWrap items in store@. Authority keys
// stay in the key store behind its driver; key@ signs through it after it has checked the content.
package keyd

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	"atoom.id/key/gen/atoom/key/pinrelease/v1alpha1/pinreleasev1alpha1connect"
	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	signerv2alpha1 "sluis.id/gen/go/sluis/signer/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	"sluis.id/kits/go/kernelclock"
	"sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/registry"
	"sluis.id/kits/go/rpc"
	"sluis.id/kits/go/store"
)

// Built-in limits that a KeyPlan may shorten and never lengthen (ADR 0006, "Floors in code").
const (
	defaultCacheTTL = 15 * time.Minute
	maxCacheTTL     = time.Hour
	// DefaultRewrapEvery is the period of the rewrap pass (ADR 0006, "Keys per board").
	DefaultRewrapEvery = 60 * time.Second
	// DefaultReloadEvery is the period of the reload of the key revocation declaration from the config source.
	DefaultReloadEvery = 15 * time.Second
)

// Config is the configuration of one key@.
type Config struct {
	Boundary     string
	RunDir       string // /run/sluis/key/<boundary>: one directory per caller below it
	StoreSocket  string // /run/sluis/store/<boundary>.sock
	DriverSocket string // /run/sluis/key/<boundary>/driver/key-store.sock
	// TransportSocket is the emit socket of the audit transport, /run/sluis/audit/<boundary>/emit.sock. The check
	// command reaches it; the Auditor is what emits.
	TransportSocket string
	// ConfigDir is the boundary's config directory, /etc/sluis/config/<boundary>, read-only to key@: the source of the KeyPlan,
	// the Boundary and the key revocation declaration, which key@ reads itself as plain documents instead of taking them
	// from store@ (REQ-KEYS-075). No configuration is signed; the delivery path is the trust (config_kind.go).
	ConfigDir string
	// StateDir is key@'s own durable local state, /var/lib/sluis-state/<boundary>/key: the board's state directory or the
	// local volume, 0700 and key@'s alone. It holds the sticky set of the keys key@ has seen revoked, so that a restart does
	// not forget them (state.go).
	StateDir string
	// ReloadEvery is the period of the reload of the key revocation declaration from the source; 0 means DefaultReloadEvery.
	ReloadEvery time.Duration
	Node        string // the name of the node in logs and audit facts: node-1 locally, the board's short name on a board
	Auditor     Auditor
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Clock says whether the kernel holds that clock to be synchronised; nil means kernelclock.Read. A data key gets a time of making,
	// and a retirement is counted from one, only with a synchronised clock (retire.go).
	Clock func() kernelclock.Observation
	// RewrapEvery is the period of the rewrap pass; 0 means DefaultRewrapEvery.
	RewrapEvery time.Duration
	// RewrapOpenGap is the least time between two data keys a rewrap pass opens (rewrap.go); 0 means
	// DefaultRewrapOpenGap and a negative value means none. RewrapOpens is the most keys one pass opens; 0 means
	// DefaultRewrapOpens.
	RewrapOpenGap time.Duration
	RewrapOpens   int
	// CheckWraps makes the check command look at the wraps of every tenant and fail while a data key lacks one
	// (`key check --wraps`). It is off for the health check, which runs every few seconds.
	CheckWraps bool
	// RefusalBurst and RefusalWindow set the rate limit of the audit facts of refusals (refuse.go): per caller and
	// reason, the first RefusalBurst refusals of a RefusalWindow are facts one by one and the rest are one summary. 0 means 10
	// and one minute. The transport's guard uses the same two numbers.
	RefusalBurst  int
	RefusalWindow time.Duration
	// RefusalHourly is the most facts of one caller and reason (of one peer uid and reason at the guard) in an hour; 0 means 60.
	RefusalHourly int
	// RefusalTotal is the most facts of one limiter (each caller's handlers, and each socket's guard) in an hour over all
	// its keys; 0 means 120. What is past it is counted in one shared summary.
	RefusalTotal int
	// Out receives what the check command reports for a person or a script; nil means os.Stdout.
	Out io.Writer
	// PinReleaseScale multiplies the polling periods of the PIN release (pinrelease.go); 0 means 1. Tests run it fast.
	PinReleaseScale float64
	// PinSleep, when set, replaces the wait between the polls of the PIN release: tests move a clock in it and count
	// the waits. It returns true when the wait ended on a signal on wake, and ctx's error when ctx ended.
	PinSleep func(ctx context.Context, d time.Duration, wake <-chan struct{}) (bool, error)
}

// purposeKey is the public half of an authority key that the key store holds for a purpose of the KeyPlan.
type purposeKey struct {
	algorithm string // ES384, ES256, RS256 or ECDH-P384
	spki      []byte
	keyID     string           // RFC 7638 thumbprint
	pub       *ecdsa.PublicKey // the key of an EC purpose; nil for the RS256 purpose
	rsa       *rsa.PublicKey   // the key of the RS256 purpose; nil for every other
}

// Server is key@.
type Server struct {
	// refusals rate limits the audit facts of the refusals of the handlers, a limiter for each caller (refuse.go); Serve closes
	// them, with their pending counts, on the way out and leaves them closed (a refusal after that is a fact on its own); a
	// later Serve makes new ones.
	refusals atomic.Pointer[refusalLimiters]
	cfg      Config
	now      func() time.Time
	clock    func() kernelclock.Observation
	st       storev2alpha1connect.StoreServiceClient
	driver   keyv1alpha1connect.KeyStoreServiceClient
	// release is the card driver's PIN release, on a socket of its own beside the key-store one (pinrelease.go). A software
	// driver has neither the service nor the socket, and key@ never calls it then.
	release pinreleasev1alpha1connect.PinReleaseServiceClient
	wraps   *store.Client[*keyv2alpha1.DataKeyWrap]
	certs   *store.Client[*keyv2alpha1.KeyCertificate]
	// revocations is the create-only kind of revoked targets (revocation.go).
	revocations *store.Client[*keyv2alpha1.KeyRevocation]
	// ring is the token keys of every node, which a declaration may name (declaration.go).
	ring *store.Client[*signerv2alpha1.SigningRing]
	// declarations is the sticky set of the keys seen revoked, and what the source said last (declaration.go).
	declarations declarations
	// metrics holds the counters of key@, which the admin socket serves at /metrics (metrics.go).
	metrics metrics
	// handoffMu serialises the installs of a certificate chain (handoff.go).
	handoffMu sync.Mutex
	// adminAllow decides from the peer's uid who may use the admin socket (admin.go): root.
	adminAllow func(uid uint32) bool
	// allows decides whether an actor may use a purpose for an operation: the registry's rule. A test replaces it to show which
	// operation a handler asks for.
	allows func(actor, scope, purpose, op string) bool
	// pinReqs and pinRels are the temp kinds of the PIN release between boards (pinrelease.go).
	pinReqs *store.Client[*keyv2alpha1.PinReleaseRequest]
	pinRels *store.Client[*keyv2alpha1.PinRelease]
	pins    pinState

	// The KeyPlan and the Boundary are read here, as plain documents of the config source, and never taken as decoded items
	// from store@ (config_kind.go).
	plan      *configKind[*configv2alpha1.KeyPlan]
	boundary  *configKind[*configv2alpha1.Boundary]
	saveState bool // this process writes the state directory (the serving process; the check command only reads it)

	// serverConfig, when set, adjusts the ServerConfig of each socket. Tests use it to name their caller; a
	// normal build has no way to set it, and the name resolver it would set exists only under the sluis_test tag.
	serverConfig func(rpc.ServerConfig) rpc.ServerConfig

	// Set by Init, read-only afterwards.
	environment   string
	defaultTenant string
	// tokenCertificate is the Boundary's switch of the token certificate (decision X1 A of 2026-11-18, ADR 0006 "Amendment of
	// 2026-11-18"). Off, which is the default, key@ gives no chain for the token-signing key, signs no certificate and keeps
	// none; the installation needs no intermediate. It is read from the verified Boundary when key@ starts.
	tokenCertificate bool

	keys        map[string]purposeKey // the asymmetric purposes of the KeyPlan
	recipient   string                // the label of this node's wrapping key: of its certificate
	wrappingPub *ecdh.PublicKey
	wrappingID  string // the RFC 7638 thumbprint of this node's wrapping key
	// pair is this node's pair (pairfile.go), and pairLabel its label: its id in the KeyPlan and in its wraps.
	pair      *wrap.PairPrivate
	pairLabel string
	// restorer is the label of the recovery pair whose wraps for this node are opened too, until a restore is finished (restoremaker.go).
	restorer atomic.Pointer[string]

	reported sync.Map // the recipient problems already audited, so that a pass repeats none

	// cardRSA limits the RS256 purpose on a card (rsalimit.go); nil on a store that has no card.
	cardRSA *rateBucket

	cache  *cache
	loadMu sync.Mutex // one data key is loaded or made at a time
	// rotateMu lets one new generation of a KV store be made at a time (rotate.go).
	rotateMu sync.Mutex
	// flights are the opens of an existing key that are under way, one for each key (withExistingKey): a burst of cold opens
	// of one key is one call to the driver, which on a card is a slow PIV operation.
	flightMu sync.Mutex
	flights  map[keyRef]*flight
	// openFn and openTimeoutOverride are the seams of the tests: the open of a key from its wrap, and how long it may take.
	openFn              func(ctx context.Context, ref keyRef) ([]byte, error)
	openTimeoutOverride time.Duration
	// maxRemovalsOverride is the seam of the tests for how many wraps of one data key a pass deletes (unlisted.go).
	maxRemovalsOverride int
	// runCtx is the context Serve runs under: the flights of opens derive theirs from it, so shutdown cancels them, and
	// flightWG is what Serve waits for before it wipes the cache. flightsClosed (under flightMu) refuses a new flight once
	// shutdown has begun, so no flight starts after the wait.
	runCtx        atomic.Pointer[context.Context]
	flightWG      sync.WaitGroup
	flightsClosed bool
	panics        panicLog
	// suspects are the data keys with a wrap that did not open for a request, or that held another key: the next pass looks at them.
	suspects sync.Map
	// least holds the least generations of the KeyPlan as key@ last read it (planMakers).
	least atomic.Pointer[map[owner]uint32]
	// shutAt holds the data keys of which no wrap opened when this node last tried, each with its shut.
	shutAt sync.Map
	// unsaved holds the data keys that are open in the cache, have no wrap for this node any more, and could not be saved yet (saveKey).
	unsaved sync.Map
	// checked is the digest of the items of each data key that a pass found in order with the key in its hand. rewrapMu guards it, and
	// waiting: since when a data key has had no wrap for this node.
	checked map[keyRef][sha256.Size]byte
	waiting map[keyRef]time.Time
	tenants sync.Map // the tenants whose keys this node has used: a rewrap pass visits them with those the store lists
	// rewrapMu lets one rewrap pass run at a time, and guards walk, what the passes remember between them, and
	// rewrapOpened, when the last key of a pass was opened (rewrap.go).
	rewrapMu     sync.Mutex
	walk         walk
	rewrapOpened time.Time
	rewrapSpent  int // the opens since then
	limits       *limiters
	// unindexed is the listing of KeyRevocation that covers the items with no entry in the index by_target (revocation.go).
	unindexed unindexedRevocations
}

// New dials store@ and the driver and returns a key@ that has not started.
func New(cfg Config) (*Server, error) {
	if cfg.Boundary == "" || cfg.RunDir == "" || cfg.StoreSocket == "" || cfg.DriverSocket == "" || cfg.Node == "" || cfg.ConfigDir == "" || cfg.StateDir == "" {
		return nil, errors.New("keyd: boundary, run-dir, store-socket, driver-socket, config-dir, state-dir and node are required")
	}
	if cfg.Auditor == nil {
		return nil, errors.New("keyd: no auditor")
	}
	if !validNode(cfg.Node) {
		return nil, errors.New("keyd: node is not a valid label")
	}
	if fi, err := os.Stat(cfg.ConfigDir); err != nil || !fi.IsDir() {
		return nil, errors.New("keyd: the config directory cannot be read")
	}
	hc, url := rpc.Dial(cfg.StoreSocket)
	st := storev2alpha1connect.NewStoreServiceClient(hc, url, rpc.ClientOptions()...)
	dc, durl := rpc.Dial(cfg.DriverSocket)
	driver := keyv1alpha1connect.NewKeyStoreServiceClient(dc, durl, rpc.ClientOptions()...)
	return newServer(cfg, st, driver)
}

func newServer(cfg Config, st storev2alpha1connect.StoreServiceClient, driver keyv1alpha1connect.KeyStoreServiceClient) (*Server, error) {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	clock := cfg.Clock
	if clock == nil {
		clock = kernelclock.Read
	}
	// DataKeyWrap is tenant-scoped, and the boundary's own purposes have no tenant.
	ws, err := store.New(st, "DataKeyWrap", func() *keyv2alpha1.DataKeyWrap { return &keyv2alpha1.DataKeyWrap{} }, store.OptionalTenant())
	if err != nil {
		return nil, err
	}
	// One value that does not decode must not hide the other wraps of its tenant.
	ws.Undecodable(func() *keyv2alpha1.DataKeyWrap { return &keyv2alpha1.DataKeyWrap{Form: undecodableForm} })
	certs, err := store.New(st, "KeyCertificate", func() *keyv2alpha1.KeyCertificate { return &keyv2alpha1.KeyCertificate{} })
	if err != nil {
		return nil, err
	}
	rev, err := store.New(st, "KeyRevocation", func() *keyv2alpha1.KeyRevocation { return &keyv2alpha1.KeyRevocation{} }, store.OptionalTenant())
	if err != nil {
		return nil, err
	}
	// The address of an item is what revokes, and nothing reads its value: one that does not parse revokes too, and hides no other.
	rev.Undecodable(func() *keyv2alpha1.KeyRevocation { return &keyv2alpha1.KeyRevocation{} })
	reqs, err := store.New(st, kindPinRequest, func() *keyv2alpha1.PinReleaseRequest { return &keyv2alpha1.PinReleaseRequest{} })
	if err != nil {
		return nil, err
	}
	rels, err := store.New(st, kindPinRelease, func() *keyv2alpha1.PinRelease { return &keyv2alpha1.PinRelease{} })
	if err != nil {
		return nil, err
	}
	ring, err := store.New(st, signingRingKind, func() *signerv2alpha1.SigningRing { return &signerv2alpha1.SigningRing{} })
	if err != nil {
		return nil, err
	}
	rc, rurl := rpc.Dial(pinrelease.ReleaseSocket(cfg.DriverSocket)) // dials at the first call, not here
	release := pinreleasev1alpha1connect.NewPinReleaseServiceClient(rc, rurl, rpc.ClientOptions()...)
	srv := &Server{cfg: cfg, now: now, clock: clock, st: st, revocations: rev, ring: ring, driver: driver, release: release, wraps: ws, certs: certs, pinReqs: reqs, pinRels: rels,
		adminAllow: rootOnly, allows: registry.KeyAllows,
		plan:     &configKind[*configv2alpha1.KeyPlan]{kind: keyPlanKind, label: "KeyPlan", op: "keyplan", reason: reasonKeyPlan, file: planFile, decode: decodeKeyPlan},
		boundary: &configKind[*configv2alpha1.Boundary]{kind: boundaryKind, label: "Boundary", op: "boundary", reason: reasonBoundary, file: boundaryFile, decode: decodeBoundaryOf(cfg.Boundary)},
		limits:   newLimiters(now)}
	srv.refusals.Store(srv.newRefusalLimiters())
	withTestCallers(srv)
	return srv, nil
}

// validNode reports whether node is a lower-case address part of reasonable length (pinrelease.ValidNode).
func validNode(node string) bool {
	return pinrelease.ValidNode(node)
}

// recipientLabel names a key in an address, as in the id of its certificate: the lower-case base32, without padding, of the
// 32 bytes of its thumbprint (52 characters, which fit the id rules of an address). It depends on the key alone. The
// recipient of a data key wrap is named by the label of its pair instead.
func recipientLabel(id string) string {
	b, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		return ""
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

// checkRunDir refuses a run directory, or a per-caller directory below it, that is missing or that group or
// world can write to (ADR 0006, "Exclusive card access"). The platform makes them; key@ does not.
func (s *Server) checkRunDir() error {
	dirs := []string{s.cfg.RunDir}
	for _, c := range registry.CallersOf("key") {
		dirs = append(dirs, filepath.Join(s.cfg.RunDir, c))
	}
	for _, d := range dirs {
		fi, err := os.Stat(d)
		if err != nil || !fi.IsDir() {
			return fmt.Errorf("run directory %s is missing", d)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("run directory %s is writable by group or world", d)
		}
	}
	return nil
}

// loadConfig reads Boundary and KeyPlan, the config kinds key@ needs (D-17: one item, id "default"), each from the plain
// document of the config source that key@ reads itself. A missing or refused document means no start.
func (s *Server) loadConfig(ctx context.Context) (*configv2alpha1.Boundary, *configv2alpha1.KeyPlan, error) {
	b, err := readKind(ctx, s, s.boundary)
	if err != nil {
		return nil, nil, err // the refusal names the kind: "boundary/default: the Boundary of the config source is refused: ..."
	}
	plan, err := readKind(ctx, s, s.plan)
	if err != nil {
		return nil, nil, err
	}
	return b, plan, nil
}

// checkFloor applies the floors in code to the driver and the environment (ADR 0006, "Floors in code"): the
// software driver refuses to start in production and warns in staging.
func (s *Server) checkFloor(ctx context.Context, environment string) error {
	caps, err := s.driver.Capabilities(ctx, connect.NewRequest(&keyv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		return fmt.Errorf("key-store driver capabilities: %w", err)
	}
	switch environment {
	case "development", "staging", "production":
	default:
		return errors.New("boundary/default: environment is not development, staging or production")
	}
	if caps.Msg.GetStore() == "software" {
		switch environment {
		case "production":
			return errors.New(errSoftwareInProduction)
		case "staging":
			slog.Warn("software key driver in staging: its keys are not hardware-held")
		}
	}
	return nil
}

// errSoftwareInProduction is the refusal of the floor.
const errSoftwareInProduction = "software key driver refused in production"

// cacheTTL reads the KeyPlan's time to live. Unset (nil or zero) is the default. A value below zero or above the
// built-in maximum is refused, and so is the KeyPlan: "A longer value is refused when the configuration loads"
// (ADR 0006, "The cache"; "Floors in code": a KeyPlan may shorten a limit and never lengthen it past the maximum).
func cacheTTL(plan *configv2alpha1.KeyPlan) (time.Duration, error) {
	if plan.GetCacheTtl() == nil {
		return defaultCacheTTL, nil
	}
	ttl := plan.GetCacheTtl().AsDuration()
	switch {
	case ttl == 0:
		return defaultCacheTTL, nil
	case ttl < 0 || ttl > maxCacheTTL:
		return 0, fmt.Errorf("keyplan/default: cache_ttl is outside 0 to %s", maxCacheTTL)
	}
	return ttl, nil
}
