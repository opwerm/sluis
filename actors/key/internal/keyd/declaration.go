package keyd

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/truvity/atoom/common/refusal"
	keyv2alpha1 "github.com/truvity/sluis/v2/gen/go/sluis/key/v2alpha1"
	"github.com/truvity/sluis/v2/kits/go/configpayload"
	"github.com/truvity/sluis/v2/kits/go/store"
)

// Only a person declares a revocation, and key@ writes KeyRevocation only for a declaration (ADR 0041, "A person
// declares, and a suspicion counts"; REQ-KEYS-108). The person signs it in the ceremony elsewhere; sluis publishes it as
// plain config, a document of the boundary's config source that key@ reads itself (config_kind.go), so that a revocation
// needs neither the token keys nor sign-in, which a compromise may have taken. key@ verifies no signature on it: the
// source's write path is the trust, and a revocation can only tighten.
//
// A revocation is sticky. Once key@ has seen a key id revoked it stays revoked, even if the entry later disappears from the
// source (a revert of the document, a rollback of the source, a hand that removes a line): the set of the keys key@ has
// seen revoked is kept in its state directory (state.go) and survives a restart, and a Sign consults it directly
// (revoked in revocation.go). What the source stopped naming is the one thing key@ does not follow, and it says so: an
// audit fact and a counter for each key, once for each removal (afterReload below), for the platform to page on.
//
// A declaration also reaches key@ on the root-only admin socket of a node (Revoke): the same plain document, the same
// rules, and a key it names is sticky as well, though it was never in the source and so its absence from the source is no
// removal.

// maxDeclaredKids bounds the keys of one declaration.
const maxDeclaredKids = 64

// reasonCodes is the closed list of the reasons of a revocation (ADR 0041; the KeyRevocation message).
var reasonCodes = []string{"compromise", "suspicion", "lost-board", "drill"}

// kidPattern is an RFC 7638 thumbprint of SHA-256: 43 characters of base64url without padding.
var kidPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// The sources of a declaration: where key@ took it from, as the audit fact names it.
const (
	sourceConfig = "config" // the document of the config source
	sourceAdmin  = "admin"  // the admin socket of the node
)

// declarations is what key@ knows of the revocations it has seen. One declaration is taken at a time (mu).
type declarations struct {
	mu sync.Mutex
	// sticky is the set of the keys seen revoked, replaced whole and never changed in place, so that a Sign reads it without
	// the lock that a reload holds while it talks to store@.
	sticky atomic.Pointer[map[string]stickyEntry]
	// applied is the digest of the document of the source that was taken whole, so that an unchanged document is not taken
	// again at every reload. It is empty until one is, and after a document that was taken in part.
	applied string
	// repaired says that the sticky keys were checked against KeyRevocation since the start (a store that lost an item gets
	// it back).
	repaired bool
}

// stickyMap is the sticky set. It is never changed by the reader.
func (d *declarations) stickyMap() map[string]stickyEntry {
	if m := d.sticky.Load(); m != nil {
		return *m
	}
	return nil
}

// setSticky replaces the sticky set.
func (d *declarations) setSticky(m map[string]stickyEntry) { d.sticky.Store(&m) }

// isSticky says whether key@ has seen the key revoked.
func (d *declarations) isSticky(kid string) bool {
	_, ok := d.stickyMap()[kid]
	return ok
}

// errDeclarationPath is a payload error at a field path.
type errDeclarationPath struct{ path, rule string }

func (e *errDeclarationPath) Error() string { return e.path + ": " + e.rule }

func badField(path, rule string) error { return &errDeclarationPath{path: path, rule: rule} }

// decodeDeclaration reads the payload of a declaration: the strict profile of the bootstrap file, one mapping with
// boundary, kids and reason, and allow_unknown when the ceremony revokes keys that no source of key@ knows. minKids is 1
// for a declaration that names keys, and 0 for the document of the source, whose list may be emptied: that is how a person
// takes an entry back, and key@ answers it with a fact (afterReload).
//
//	boundary: dev
//	kids:
//	  - <RFC 7638 thumbprint>
//	reason: compromise
//	allow_unknown: true      # optional
func decodeDeclaration(payload []byte, minKids int) (*keyv2alpha1.KeyRevocationDeclaration, error) {
	root, err := configpayload.StrictYAML(payload)
	if err != nil {
		return nil, badField("", "not the strict YAML profile")
	}
	top, err := asMapping(root, "")
	if err != nil {
		return nil, badField("", "must be a mapping")
	}
	for k := range top.m {
		if k != "boundary" && k != "kids" && k != "reason" && k != "allow_unknown" {
			return nil, badField(k, "not a field of a declaration")
		}
	}
	d := &keyv2alpha1.KeyRevocationDeclaration{}
	b := top.m["boundary"]
	if b == nil || !configpayload.IsString(b) || !validPart(b.Value) {
		return nil, badField("boundary", "must be the name of a boundary")
	}
	d.Boundary = b.Value
	r := top.m["reason"]
	if r == nil || !configpayload.IsString(r) || !slices.Contains(reasonCodes, r.Value) {
		return nil, badField("reason", "must be compromise, suspicion, lost-board or drill")
	}
	d.Reason = r.Value
	if a := top.m["allow_unknown"]; a != nil {
		if a.Kind != yaml.ScalarNode || configpayload.ScalarOf(a) != configpayload.KindBool {
			return nil, badField("allow_unknown", "must be true or false")
		}
		d.AllowUnknown = a.Value == "true"
	}
	ks := top.m["kids"]
	if ks == nil || ks.Kind != yaml.SequenceNode || len(ks.Content) < minKids || len(ks.Content) > maxDeclaredKids {
		return nil, badField("kids", fmt.Sprintf("must be a list of %d to %d key ids", minKids, maxDeclaredKids))
	}
	for i, k := range ks.Content {
		path := fmt.Sprintf("kids[%d]", i)
		if !configpayload.IsString(k) || !kidPattern.MatchString(k.Value) {
			return nil, badField(path, "not an RFC 7638 thumbprint")
		}
		if slices.Contains(d.Kids, k.Value) {
			return nil, badField(path, "listed twice")
		}
		d.Kids = append(d.Kids, k.Value)
	}
	return d, nil
}

// signingRingKind is the kind of the token keys every node's signer publishes, which key@ reads to know another
// node's key (kinds.yaml: SigningRing; one item, default).
const signingRingKind = "SigningRing"

// kidCheck is what key@ knows of the kids of a declaration.
type kidCheck struct {
	unknown  []int // the indexes of the kids that no source knows
	wrapping int   // the index of the first kid that is a wrapping key, or -1
}

// checkKids sorts the kids of a declaration. A kid is known when it is a signing key that this key@ holds (any
// signing purpose of the KeyPlan), a token key that the ring lists for any node, or a key that a KeyCertificate of a
// signing purpose certifies. On a retry, a kid that KeyRevocation already lists is known too, and so is one that key@ saw
// revoked before, so a key that has left the ring since the first delivery does not stop the retry. A wrapping key (this
// node's, a recipient of the KeyPlan, or one a wrapping KeyCertificate certifies) is not a signing key: its revocation is a
// recipient's, which a declaration of this version does not carry, so it is refused whatever allow_unknown says (ADR 0041,
// "The declaration"). The store is read only when a kid is not this node's own signing key; a store@ that does not answer
// is "unavailable", never "unknown".
//
// What "known" guards: a mistyped kid, or one of another boundary, is refused instead of being written as a revocation
// that stops nothing while the operator believes the key revoked. The ring is written by every node's signer, and a
// signer can drop its own key from it; a key no source knows (a lost board's own keys, that left) is revoked with
// allow_unknown, which the declaration carries. A store@ that lies can add a kid (whose revocation stops nothing) or hide one
// (the declaration is refused, and says so); it cannot make key@ skip a revocation silently.
func (s *Server) checkKids(ctx context.Context, kids []string, retry bool) (kidCheck, error) {
	out := kidCheck{wrapping: -1}
	known, wrapping := map[string]bool{}, map[string]bool{}
	for _, pk := range s.keys {
		if pk.algorithm == algECDH {
			wrapping[pk.keyID] = true
		} else {
			known[pk.keyID] = true
		}
	}
	var rest []int
	for i, kid := range kids {
		if !known[kid] {
			rest = append(rest, i)
		}
	}
	if len(rest) == 0 {
		return out, nil
	}
	plan, err := readKind(ctx, s, s.plan)
	if err != nil {
		return out, err
	}
	for _, id := range plan.GetRecipients() {
		wrapping[id] = true
	}
	for token := ""; ; {
		items, next, err := s.certs.List(ctx, "", store.PageSize(200), store.PageToken(token))
		if err != nil {
			return out, err
		}
		for _, c := range items {
			id, err := spkiThumbprint(c.Value.GetSpkiDer())
			if err != nil {
				continue
			}
			if c.Value.GetPurpose() == wrappingPurpose {
				wrapping[id] = true
			} else {
				known[id] = true
			}
		}
		if next == "" {
			break
		}
		token = next
	}
	for _, i := range rest {
		if wrapping[kids[i]] {
			out.wrapping = i
			return out, nil
		}
	}
	it, err := s.ring.Get(ctx, "", "default")
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return out, err
	default:
		for _, k := range it.Value.GetKeys() {
			known[k.GetKeyId()] = true
		}
	}
	var revoked map[string]struct{}
	for _, i := range rest {
		if known[kids[i]] {
			continue
		}
		if retry {
			if s.declarations.isSticky(kids[i]) {
				continue // seen revoked before: a key that has left the ring since is still the key that was revoked
			}
			// A listing, as the checks of a Sign and a release do: a Get of a kid that is not revoked is a refusal that store@ audits.
			if revoked == nil {
				ids, err := s.revokedIDs(ctx)
				if err != nil {
					return out, err
				}
				revoked = ids
			}
			if _, ok := revoked[revocationID(targetKid, kids[i])]; ok {
				continue
			}
		}
		out.unknown = append(out.unknown, i)
	}
	return out, nil
}

// writeTimeout bounds the writes and the audit fact of a declaration, which do not stop when the caller goes away.
const writeTimeout = 30 * time.Second

// declReject is the refusal of a declaration: the Connect code, the reason and the path of the field.
type declReject struct {
	code         connect.Code
	reason, path string
}

func (r *declReject) Error() string { return "the declaration is refused: " + r.reason }

func reject(code connect.Code, reason, path string) *declReject {
	return &declReject{code: code, reason: reason, path: path}
}

// errPartial is a declaration that store@ stopped half way: the keys written stay revoked and the rest are pending.
var errPartial = errors.New("the declaration is taken in part")

// Revoke takes a declaration from the admin socket and writes one KeyRevocation item for each key it names
// (KeyAdminService). The document is plain: one that is signed is refused as not plain, and no signature is verified, for
// none is expected. The steps, each a refusal that is audited: the document, the payload, the boundary, and every kid known
// unless the declaration allows unknown ones.
//
// A key that KeyRevocation lists already counts as revoked (a revocation is never undone and never repeated), so delivering
// a declaration again completes what a store@ failure stopped half way. The sticky set is saved before the first item is
// written. The writes and the audit fact run to their end even when the caller goes away; a declaration stopped half way is
// refused as "partial", with the keys still pending.
func (s *Server) Revoke(ctx context.Context, req *connect.Request[keyv2alpha1.RevokeRequest]) (*connect.Response[keyv2alpha1.RevokeResponse], error) {
	const caller, op = adminCaller, "revoke"
	refuse := func(code connect.Code, reason, path string) error {
		return s.refuse(ctx, caller, op, "", "", code, reason, path)
	}
	s.declarations.mu.Lock()
	defer s.declarations.mu.Unlock()

	doc := req.Msg.GetDeclaration()
	if len(doc) > configpayload.MaxDocument || configpayload.IsSigned(doc) {
		slog.Warn("a key revocation declaration is refused", "why", "not a plain document")
		return nil, refuse(connect.CodePermissionDenied, reasonDeclaration, "declaration")
	}
	d, err := decodeDeclaration(doc, 1)
	if err != nil {
		var pe *errDeclarationPath
		path := "declaration"
		if errors.As(err, &pe) && pe.path != "" {
			path = pe.path
		}
		return nil, refuse(connect.CodeInvalidArgument, reasonSchema, path)
	}
	peer, _ := adminPeerOf(ctx)
	out, err := s.takeDeclaration(ctx, d, sha512.Sum384(doc), sourceAdmin, peer)
	var rj *declReject
	switch {
	case errors.As(err, &rj):
		return nil, refuse(rj.code, rj.reason, rj.path)
	case err != nil:
		e := refusal.New(connect.CodeUnavailable, reasonPartial, "")
		if detail, derr := connect.NewErrorDetail(out); derr == nil {
			e.AddDetail(detail)
		}
		return nil, e
	}
	return connect.NewResponse(out), nil
}

// takeDeclaration takes a declaration whose payload was read, with the lock held: the boundary, the kids, the sticky set and
// the items. It returns *declReject for a declaration that is refused (nothing is written), errPartial with the response for
// one that store@ stopped half way (the keys written stay, and the rest are pending), and the response when all is done.
func (s *Server) takeDeclaration(ctx context.Context, d *keyv2alpha1.KeyRevocationDeclaration, sum [48]byte, source string, peer uint32) (*keyv2alpha1.RevokeResponse, error) {
	if d.GetBoundary() != s.cfg.Boundary {
		return nil, reject(connect.CodePermissionDenied, reasonOtherBoundary, "boundary")
	}
	retry := slices.ContainsFunc(d.GetKids(), s.declarations.isSticky)
	kc, err := s.checkKids(ctx, d.GetKids(), retry)
	if err != nil {
		slog.Warn("the KeyPlan, KeyCertificate, SigningRing or KeyRevocation cannot be read: the declaration is not taken")
		return nil, reject(connect.CodeUnavailable, reasonStore, "")
	}
	if kc.wrapping >= 0 {
		return nil, reject(connect.CodeFailedPrecondition, reasonWrappingKey, fmt.Sprintf("kids[%d]", kc.wrapping))
	}
	unknownAt := kc.unknown
	if len(unknownAt) > 0 && !d.GetAllowUnknown() {
		return nil, reject(connect.CodeFailedPrecondition, reasonUnknownKid, fmt.Sprintf("kids[%d]", unknownAt[0]))
	}
	unknown := map[string]bool{}
	for _, i := range unknownAt {
		unknown[d.GetKids()[i]] = true
	}
	// The sticky set comes first, and is saved before the first item is written: a declaration whose set cannot be saved is
	// not taken, and a key that is in the set is revoked whatever store@ does.
	if err := s.addSticky(d, source); err != nil {
		slog.Error("the sticky set of revoked keys cannot be saved", "err", err)
		return nil, reject(connect.CodeUnavailable, reasonState, "")
	}

	// From here the declaration is taken: the writes and the fact do not stop with the caller.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	now := timestamppb.New(s.now())
	out := &keyv2alpha1.RevokeResponse{}
	t := tally{}
	for _, kid := range d.GetKids() {
		k := &keyv2alpha1.RevokedKey{Kid: kid, Unknown: unknown[kid]}
		out.Keys = append(out.Keys, k)
		if len(t.pending) > 0 {
			k.Pending = true
			t.pending = append(t.pending, kid)
			continue
		}
		item := &keyv2alpha1.KeyRevocation{TargetKind: targetKid, Target: kid, ReasonCode: d.GetReason(), RevokedAt: now}
		_, err := s.revocations.Create(wctx, "", revocationID(targetKid, kid), item, store.WithIndex(indexByTarget, targetIndexValue(targetKid, kid)))
		switch {
		case err == nil:
			t.written = append(t.written, kid)
		case errors.Is(err, store.ErrExists):
			k.Already = true
			t.already = append(t.already, kid)
		default:
			slog.Error("KeyRevocation cannot be written: the declaration is taken in part; deliver it again", "written", len(t.written)+len(t.already), "of", len(d.GetKids()))
			k.Pending = true
			t.pending = append(t.pending, kid)
		}
	}
	// The revocation stands whatever the audit transport does: a tightening does not wait (principle 12). The fact is
	// made durable or the answer says it was not (REQ-SEC-034).
	ev := revokeEvent(sum, d, t, unknownAt, retry, source, s.cfg.Node, peer)
	ev.BestEffort = true // the revocation stands if the fact is lost, so the emitter counts the loss
	out.Audited = s.auditBlocking(wctx, ev) == nil
	// The alert (REQ-SEC-036): an error line with the closed word `alert=key-revoked`, the form every actor's alerts have
	// (a rule that reads the log of key@ keys on the word), naming the keys this declaration revoked now, the reason and the
	// source it came from. It stands whatever the audit transport did. It is raised too when nothing was written and keys
	// are pending (store@ down): someone declared a compromise and it has not landed, which is when the alert matters most;
	// `pending_kids` names them. A retry that finds the keys revoked already revoked nothing and says nothing more. The keys
	// are public thumbprints, at most 64.
	if len(t.written) > 0 || len(t.pending) > 0 {
		slog.Error("keys revoked: a declaration revokes keys", "alert", "key-revoked", "kids", nonNil(t.written), "pending_kids", nonNil(t.pending),
			"reason", d.GetReason(), "source", source, "node", s.cfg.Node, "peer_uid", peer, "pending", len(t.pending), "audited", out.Audited)
	}
	if len(t.pending) > 0 {
		return out, errPartial
	}
	slog.Warn("keys revoked", "reason", d.GetReason(), "source", source, "written", len(t.written), "already", len(t.already), "unknown", len(unknownAt), "retry", retry)
	return out, nil
}

// addSticky adds the keys of a declaration to the sticky set and saves it. A key already in the set keeps its reason; one
// that the source names again after its removal was reported is no longer removed. The set in memory is replaced only after
// the file is saved.
func (s *Server) addSticky(d *keyv2alpha1.KeyRevocationDeclaration, source string) error {
	cur := s.declarations.stickyMap()
	next := make(map[string]stickyEntry, len(cur)+len(d.GetKids()))
	for k, v := range cur {
		next[k] = v
	}
	changed := false
	for _, kid := range d.GetKids() {
		old, had := next[kid]
		e := old
		if !had {
			e.reason = d.GetReason()
		}
		if source == sourceConfig {
			e.fromSource, e.removed = true, false
		}
		if !had || e != old {
			next[kid] = e
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveSticky(next)
}

// saveSticky saves a sticky set and makes it the set in force. The check command only reads the state directory and saves
// nothing.
func (s *Server) saveSticky(next map[string]stickyEntry) error {
	if s.saveState {
		if err := s.writeStateFile(stickyFile, stickyText(next)); err != nil {
			return err
		}
	}
	s.declarations.setSticky(next)
	return nil
}

// readDeclaration reads the document of the source: it must be plain (a signed document is refused), the strict profile, and
// for this boundary.
func (s *Server) readDeclaration(doc []byte) (*keyv2alpha1.KeyRevocationDeclaration, error) {
	if err := configpayload.RefuseSigned(doc); err != nil {
		return nil, err
	}
	dec, err := decodeDeclaration(doc, 0)
	if err != nil {
		return nil, err
	}
	if dec.GetBoundary() != s.cfg.Boundary {
		return nil, reject(connect.CodePermissionDenied, reasonOtherBoundary, "boundary")
	}
	return dec, nil
}

// ReloadRevocations reads the key revocation declaration of the config source and takes what it names: the keys that are
// new to key@ are revoked and made sticky, and a key that key@ saw revoked and the document no longer names is reported once,
// by an audit fact and a count (afterReload). It runs at the start and every ReloadEvery. A source with no declaration is
// the empty one. A declaration that cannot be read now is no verdict and changes nothing; one that is refused (signed, not
// the strict profile, another boundary, a kid unknown) is audited once and changes nothing either, so a bad edit never
// loosens a revocation, and key@ holds the keys it has.
func (s *Server) ReloadRevocations(ctx context.Context) error {
	d := &s.declarations
	d.mu.Lock()
	defer d.mu.Unlock()

	doc, err := readSource(s.cfg.ConfigDir, declarationFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		doc = nil
	case err != nil:
		return err
	}
	sum := sha512.Sum384(doc)
	digest := hex.EncodeToString(sum[:])
	var named []string
	var partial error
	if doc != nil {
		dec, err := s.readDeclaration(doc)
		if err != nil {
			s.refuseDeclaration(ctx, digest, err)
			return err
		}
		named = dec.GetKids()
		if len(named) > 0 && d.applied != digest {
			_, err := s.takeDeclaration(ctx, dec, sum, sourceConfig, 0)
			var rj *declReject
			switch {
			case errors.As(err, &rj):
				s.refuseDeclaration(ctx, digest, err)
				return err
			case err != nil:
				d.applied = "" // taken in part: the next reload takes it again; the keys written are in force
				partial = err
			default:
				d.applied = digest
			}
		} else {
			d.applied = digest
		}
	}
	if err := s.afterReload(ctx, named, digest); err != nil {
		return err
	}
	return partial
}

// afterReload judges the sticky set against the keys the document names: it reports each removal once, and, at the first
// reload after the start and after a removal, makes sure that KeyRevocation lists every key of the set.
func (s *Server) afterReload(ctx context.Context, named []string, digest string) error {
	d := &s.declarations
	cur := d.stickyMap()
	var removed []string
	for kid, e := range cur {
		if e.fromSource && !e.removed && !slices.Contains(named, kid) {
			removed = append(removed, kid)
		}
	}
	slices.Sort(removed)
	if len(removed) > 0 {
		next := make(map[string]stickyEntry, len(cur))
		for k, v := range cur {
			next[k] = v
		}
		for _, kid := range removed {
			e := next[kid]
			e.removed = true
			next[kid] = e
		}
		// Saved before it is reported: a removal that cannot be remembered is reported at the next reload, not twice.
		if err := s.saveSticky(next); err != nil {
			slog.Error("the sticky set of revoked keys cannot be saved", "err", err)
			return err
		}
		for _, kid := range removed {
			s.metrics.revocationRemoved.Add(1)
			slog.Error("a revoked key is no longer named by the key revocation declaration of the source: it stays revoked",
				"alert", "key-revocation-removed", "kid", kid, "reason", cur[kid].reason, "node", s.cfg.Node)
			s.audit(ctx, Event{
				Action: ActionRevocationRemoved, Failure: true, Reason: reasonRevocationRemoved,
				Fields: map[string]any{"kid": kid, "reason": cur[kid].reason, "node": s.cfg.Node, "document_sha384": digest},
			})
		}
	}
	if !d.repaired || len(removed) > 0 {
		if err := s.repairRevocations(ctx); err != nil {
			slog.Warn("KeyRevocation cannot be checked against the keys key@ has seen revoked", "err", err)
			return nil // the sticky set holds them in the meantime, and the next reload tries again
		}
		d.repaired = true
	}
	return nil
}

// repairRevocations writes the KeyRevocation item of each key of the sticky set that store@ does not list: the set is key@'s
// own record, and the item is what the other actors read. A listing that cannot be read is an error and writes nothing.
func (s *Server) repairRevocations(ctx context.Context) error {
	cur := s.declarations.stickyMap()
	if len(cur) == 0 {
		return nil
	}
	ids, err := s.revokedIDs(ctx)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	now := timestamppb.New(s.now())
	for kid, e := range cur {
		if _, ok := ids[revocationID(targetKid, kid)]; ok {
			continue
		}
		item := &keyv2alpha1.KeyRevocation{TargetKind: targetKid, Target: kid, ReasonCode: e.reason, RevokedAt: now}
		if _, err := s.revocations.Create(wctx, "", revocationID(targetKid, kid), item, store.WithIndex(indexByTarget, targetIndexValue(targetKid, kid))); err != nil && !errors.Is(err, store.ErrExists) {
			return err
		}
		slog.Error("KeyRevocation lacked a key that key@ saw revoked: written again", "alert", "key-revoked", "kid", kid, "reason", e.reason)
	}
	return nil
}

// refuseDeclaration audits a declaration of the source that was refused, once for each distinct document and reason, and
// logs it. The sticky set stays as it is.
func (s *Server) refuseDeclaration(ctx context.Context, digest string, why error) {
	reason := why.Error()
	var rj *declReject
	var pe *errDeclarationPath
	switch {
	case errors.As(why, &rj):
		reason = rj.reason
		if rj.path != "" {
			reason += " at " + rj.path
		}
	case errors.As(why, &pe):
		reason = "payload: " + pe.Error()
	}
	key := "revocation-list:" + digest + ":" + reason
	if _, dup := s.reported.LoadOrStore(key, struct{}{}); dup {
		return
	}
	slog.Warn("the key revocation declaration of the config source is refused: key@ keeps the keys it has seen revoked", "why", reason)
	s.audit(ctx, Event{
		Action: ActionRefuse, Failure: true, Reason: reasonRevocationList,
		Fields: map[string]any{"op": "revocation-list", "why": reason, "keeps_the_verified_one": len(s.declarations.stickyMap()) > 0, "document_sha384": digest},
	})
}

// tally is what a declaration did with its keys.
type tally struct{ written, already, pending []string }

// revokeEvent is the audit fact of a declaration: the keys and the reason, with the source it came from, the node that took it
// and the uid that delivered it on the admin socket, 0 for the config source (REQ-SEC-034). It names no value of a key.
func revokeEvent(sum [48]byte, d *keyv2alpha1.KeyRevocationDeclaration, t tally, unknownAt []int, retry bool, source, node string, peer uint32) Event {
	unknown := []string{}
	for _, i := range unknownAt {
		unknown = append(unknown, d.GetKids()[i])
	}
	partial := len(t.pending) > 0
	return Event{
		Action: ActionRevoke, Failure: partial, Reason: d.GetReason(),
		Fields: map[string]any{
			"kids": slices.Clone(d.GetKids()), "written": nonNil(t.written), "already": nonNil(t.already),
			"pending": nonNil(t.pending), "unknown": unknown, "reason": d.GetReason(), "source": source,
			"document_sha384": hex.EncodeToString(sum[:]), "partial": partial, "retry": retry,
			"node": node, "peer_uid": int64(peer),
		},
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
