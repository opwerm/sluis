package keyd

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/configpayload"
	"sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/store"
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

// The closed list of the reasons of a revocation and the form of a key id, those of the reader of the declaration
// (kits/go/pinrelease), which the card driver uses too.
var (
	reasonCodes = pinrelease.ReasonCodes
	kidPattern  = pinrelease.KidPattern
)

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
	// keysOf is the digest of the document whose signing keys were taken while its recipients were refused.
	keysOf string
	// repaired says that the sticky keys were checked against KeyRevocation since the start (a store that lost an item gets
	// it back).
	repaired bool
	// missing says that a listing lacked a withdrawal that this node declared, so that the next reload writes it again: a board that was
	// stolen gets no wraps back because somebody deleted an item.
	missing atomic.Bool
	// unsent is the audit facts of declarations that the transport does not have yet (unsent.go).
	unsent []unsentFact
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
// signing purpose certifies, or a signing key that the slot map lists for any node. On a retry, a kid that KeyRevocation already lists is known too, and so is one that key@ saw
// revoked before, so a key that has left the ring since the first delivery does not stop the retry. A wrapping key (this
// node's, a recipient of the KeyPlan, or one a wrapping KeyCertificate certifies) is not a signing key: its revocation is a
// recipient's, which a declaration names by the label of its pair, so it is refused whatever allow_unknown says (ADR 0041,
// "The declaration"). What the slot map lists as a signing key is one, whatever a certificate in the store says. The store is read only when a kid is not this node's own signing key; a store@ that does not answer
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
	// The plan lists labels: the kid of a wrapping key is the thumbprint of the P-384 half of a pair.
	pairs, err := planPairs(plan)
	if err != nil {
		return out, err
	}
	for _, p := range slices.Concat(pairs.Recovery, pairs.Nodes) {
		id, err := spkiThumbprint(p.SPKI())
		if err != nil {
			return out, err
		}
		wrapping[id] = true
	}
	for _, n := range plan.GetSlotMap() {
		listed, err := slotKids(n)
		if err != nil {
			return out, err
		}
		for _, kid := range listed {
			known[kid] = known[kid] || !wrapping[kid]
		}
	}
	if rest = slices.DeleteFunc(rest, func(i int) bool { return known[kids[i]] }); len(rest) == 0 {
		return out, nil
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
	// recipients says that only the recipients of the declaration are refused: its signing keys passed their checks.
	recipients bool
}

func (r *declReject) Error() string { return "the declaration is refused: " + r.reason }

func reject(code connect.Code, reason, path string) *declReject {
	return &declReject{code: code, reason: reason, path: path}
}

// errPartial is a declaration that store@ stopped half way: the keys written stay revoked and the rest are pending.
var errPartial = errors.New("the declaration is taken in part")

// Revoke takes a declaration from the admin socket and writes one KeyRevocation item for each key it names
// (KeyAdminService). The document is plain: one that is signed is refused as not plain, and no signature is verified, for
// none is expected. The steps, each a refusal that is audited: the document, the payload, the boundary, every kid known
// unless the declaration allows unknown ones, and the checks of the nodes that it withdraws (checkWithdrawal).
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
	d, err := pinrelease.DecodeDeclaration(doc, 1)
	if err != nil {
		var pe *pinrelease.DeclarationError
		path := "declaration"
		if errors.As(err, &pe) && pe.Path != "" {
			path = pe.Path
		}
		return nil, refuse(connect.CodeInvalidArgument, reasonSchema, path)
	}
	peer, _ := adminPeerOf(ctx)
	out, err := s.takeDeclaration(ctx, d, sha512.Sum384(doc), sourceAdmin, peer, req.Msg.GetEvenIfKeysAreLost())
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
//
// The keys are written first and the recipients after them: a stolen board that still signs does more harm than one that still gets wraps.
func (s *Server) takeDeclaration(ctx context.Context, d *keyv2alpha1.KeyRevocationDeclaration, sum [48]byte, source string, peer uint32, evenIfLost bool) (*keyv2alpha1.RevokeResponse, error) {
	if d.GetBoundary() != s.cfg.Boundary {
		return nil, reject(connect.CodePermissionDenied, reasonOtherBoundary, "boundary")
	}
	retry := slices.ContainsFunc(stickyKeys(d), s.declarations.isSticky)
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
	unlistedAt, err := s.checkWithdrawal(ctx, d, source, evenIfLost)
	if err != nil {
		if rj := (*declReject)(nil); errors.As(err, &rj) {
			rj.recipients = true
		}
		return nil, err
	}
	event := func(t, r tally) Event {
		ev := revokeEvent(sum, d, t, r, unknownAt, retry, source, s.cfg.Node, peer)
		if len(d.GetRecipients()) > 0 && evenIfLost {
			ev.Fields["even_if_keys_are_lost"] = true
		}
		ev.BestEffort = true // the revocation stands if the fact is lost, so the emitter counts the loss
		return ev
	}
	// The fact is kept before the declaration is taken, as it is when every item is written: that is what a start after a stop between
	// the steps makes true before it sends it (unsent.go).
	fact := s.keepFact(ctx, event(s.declarations.foreseen(d.GetKids(), ""), s.declarations.foreseen(d.GetRecipients(), stickyRecipient)), stickyKeys(d),
		hex.EncodeToString(sum[:]), source)
	// The sticky set comes first, and is saved before the first item is written: a declaration whose set cannot be saved is
	// not taken, and a key that is in the set is revoked whatever store@ does.
	if err := s.addSticky(d, source); err != nil {
		if fact.fresh { // one that waited belongs to an earlier delivery, which was taken
			s.dropFact(fact.id)
		}
		slog.Error("the sticky set of revoked keys cannot be saved", "err", err)
		return nil, reject(connect.CodeUnavailable, reasonState, "")
	}

	// From here the declaration is taken: the writes and the fact do not stop with the caller.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	if len(d.GetRecipients()) > 0 {
		s.markHeld(wctx, s.cache.refs()) // nothing more is sealed under a key that would be lost with the node
	}
	now := timestamppb.New(s.now())
	out := &keyv2alpha1.RevokeResponse{}
	stopped := false
	write := func(t *tally, kind, target string) (already, pending bool) {
		if !stopped {
			err := s.writeRevocation(wctx, kind, target, d.GetReason(), now)
			switch {
			case err == nil:
				t.written = append(t.written, target)
				return false, false
			case errors.Is(err, store.ErrExists):
				t.already = append(t.already, target)
				return true, false
			}
			slog.Error("KeyRevocation cannot be written: the declaration is taken in part; deliver it again", "of", len(d.GetKids())+len(d.GetRecipients()))
			stopped = true
		}
		t.pending = append(t.pending, target)
		return false, true
	}
	var t, r tally // the keys, and the recipients
	for i, kid := range d.GetKids() {
		k := &keyv2alpha1.RevokedKey{Kid: kid, Unknown: slices.Contains(unknownAt, i)}
		k.Already, k.Pending = write(&t, targetKid, kid)
		out.Keys = append(out.Keys, k)
	}
	for i, label := range d.GetRecipients() {
		k := &keyv2alpha1.RevokedRecipient{Recipient: label, Unknown: slices.Contains(unlistedAt, i)}
		k.Already, k.Pending = write(&r, targetRecipient, label)
		out.Recipients = append(out.Recipients, k)
	}
	// The revocation stands whatever the audit transport does: a tightening does not wait (principle 12). The fact is
	// made durable or the answer says it was not (REQ-SEC-034), and then a later reload sends it.
	out.Audited = s.sendFact(wctx, fact, t, r, event) == nil
	// The alert (REQ-SEC-036): an error line with the closed word `alert=key-revoked`, the form every actor's alerts have
	// (a rule that reads the log of key@ keys on the word), naming the keys this declaration revoked now, the reason and the
	// source it came from. It stands whatever the audit transport did. It is raised too when nothing was written and keys
	// are pending (store@ down): someone declared a compromise and it has not landed, which is when the alert matters most;
	// `pending_kids` names them. A retry that finds the keys revoked already revoked nothing and says nothing more. The keys
	// are public thumbprints, at most 64.
	if pending := len(t.pending) + len(r.pending); len(t.written)+len(r.written)+pending > 0 {
		slog.Error("keys revoked: a declaration revokes keys", "alert", "key-revoked", "kids", nonNil(t.written), "pending_kids", nonNil(t.pending),
			"recipients", nonNil(r.written), "pending_recipients", nonNil(r.pending),
			"reason", d.GetReason(), "source", source, "node", s.cfg.Node, "peer_uid", peer, "pending", pending, "audited", out.Audited)
	}
	if len(d.GetRecipients()) > 0 {
		s.saveHeld(context.WithoutCancel(ctx))
	}
	if stopped {
		return out, errPartial
	}
	slog.Warn("keys revoked", "reason", d.GetReason(), "source", source, "written", len(t.written)+len(r.written), "already", len(t.already)+len(r.already), "unknown", len(unknownAt)+len(unlistedAt), "retry", retry)
	return out, nil
}

// foreseen is what a declaration does with its keys, or its recipients, when every item is written: those that this node saw revoked before
// are there already.
func (d *declarations) foreseen(names []string, prefix string) tally {
	var t tally
	for _, n := range names {
		if d.isSticky(prefix + n) {
			t.already = append(t.already, n)
		} else {
			t.written = append(t.written, n)
		}
	}
	return t
}

// writeRevocation creates the item that revokes a target, with its entry of the index.
func (s *Server) writeRevocation(ctx context.Context, kind, target, reason string, at *timestamppb.Timestamp) error {
	item := &keyv2alpha1.KeyRevocation{TargetKind: kind, Target: target, ReasonCode: reason, RevokedAt: at}
	_, err := s.revocations.Create(ctx, "", revocationID(kind, target), item, store.WithIndex(indexByTarget, targetIndexValue(kind, target)))
	return err
}

// addSticky adds the keys and the recipients of a declaration to the sticky set and saves it. A key already in the set keeps its reason; one
// that the source names again after its removal was reported is no longer removed. The set in memory is replaced only after
// the file is saved.
func (s *Server) addSticky(d *keyv2alpha1.KeyRevocationDeclaration, source string) error {
	cur := s.declarations.stickyMap()
	named := stickyKeys(d)
	next := make(map[string]stickyEntry, len(cur)+len(named))
	for k, v := range cur {
		next[k] = v
	}
	changed := false
	for _, kid := range named {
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
	dec, err := pinrelease.DecodeDeclaration(doc, 0)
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
// loosens a revocation, and key@ holds the keys it has. Before all that it sends the audit facts that an earlier declaration left (unsent.go).
//
// When only the recipients are refused (checkWithdrawal), the signing keys that the document names are taken all the same, once: a stolen
// board that signs does more harm than one that still gets wraps. The recipients are tried again at every reload.
func (s *Server) ReloadRevocations(ctx context.Context) error {
	d := &s.declarations
	d.mu.Lock()
	defer d.mu.Unlock()
	s.sendUnsent(ctx)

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
		named = stickyKeys(dec)
		if len(named) > 0 && d.applied != digest {
			_, err := s.takeDeclaration(ctx, dec, sum, sourceConfig, 0, false)
			var rj *declReject
			switch {
			case errors.As(err, &rj):
				s.refuseDeclaration(ctx, digest, err)
				if !rj.recipients || len(dec.GetKids()) == 0 {
					return err
				}
				partial = errors.Join(err, s.takeKeysOf(ctx, dec, sum, digest))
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

// takeKeysOf takes the signing keys of a document of the source whose recipients were refused, once for each document.
func (s *Server) takeKeysOf(ctx context.Context, d *keyv2alpha1.KeyRevocationDeclaration, sum [48]byte, digest string) error {
	if s.declarations.keysOf == digest {
		return nil
	}
	keys := proto.CloneOf(d)
	keys.Recipients = nil
	if _, err := s.takeDeclaration(ctx, keys, sum, sourceConfig, 0, false); err != nil {
		return err // the next reload takes them again
	}
	s.declarations.keysOf = digest
	return nil
}

// afterReload judges the sticky set against the keys the document names: it reports each removal once, and, at the first
// reload after the start, after a removal and after a listing that lacked a withdrawal, makes sure that KeyRevocation lists every key
// and recipient of the set.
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
	if d.missing.Swap(false) || !d.repaired || len(removed) > 0 {
		if err := s.repairRevocations(ctx); err != nil {
			d.repaired = false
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
		kind, target := targetKid, kid
		if label, ok := strings.CutPrefix(kid, stickyRecipient); ok {
			kind, target = targetRecipient, label
		}
		if _, ok := ids[revocationID(kind, target)]; ok {
			continue
		}
		if err := s.writeRevocation(wctx, kind, target, e.reason, now); err != nil && !errors.Is(err, store.ErrExists) {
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
	var pe *pinrelease.DeclarationError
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

// tally is what a declaration did with its keys, or with its recipients.
type tally struct{ written, already, pending []string }

// revokeEvent is the audit fact of a declaration: the keys, the recipients when it names some, and the reason, with the source it came from, the node that took it
// and the uid that delivered it on the admin socket, 0 for the config source (REQ-SEC-034). It names no value of a key.
func revokeEvent(sum [48]byte, d *keyv2alpha1.KeyRevocationDeclaration, t, r tally, unknownAt []int, retry bool, source, node string, peer uint32) Event {
	unknown := []string{}
	for _, i := range unknownAt {
		unknown = append(unknown, d.GetKids()[i])
	}
	partial := len(t.pending)+len(r.pending) > 0
	fields := map[string]any{
		"kids": nonNil(slices.Clone(d.GetKids())), "written": nonNil(t.written), "already": nonNil(t.already),
		"pending": nonNil(t.pending), "unknown": unknown, "reason": d.GetReason(), "source": source,
		"document_sha384": hex.EncodeToString(sum[:]), "partial": partial, "retry": retry,
		"node": node, "peer_uid": int64(peer),
	}
	if len(d.GetRecipients()) > 0 {
		fields["recipients"], fields["pending_recipients"] = slices.Clone(d.GetRecipients()), nonNil(r.pending)
	}
	return Event{Action: ActionRevoke, Failure: partial, Reason: d.GetReason(), Fields: fields}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
