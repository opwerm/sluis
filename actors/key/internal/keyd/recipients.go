package keyd

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	spin "sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/store"
)

// Who may receive a wrap (ADR 0006, ADR 0101): the recipients are the list in the KeyPlan and no one else
// (REQ-KEYS-075). Each is the label of a pair of an ML-KEM-1024 key and a P-384 key; pinrelease.CheckPairPlan has the
// rules. Both public halves of every recipient come from the KeyPlan (node_keys, recovery_keys) and none from the store.
// The KeyCertificate items in the store are only compared with the plan.

// reasonRecipient is the reason of an audit fact about the recipients: a certificate whose key the plan does not list, or
// wraps that prove nothing (unlisted.go).
const reasonRecipient = "recipient"

// recipient is one that may open data keys: the label of its pair, which is its id in the KeyPlan and the recipient part of
// the id of its wraps, and its public halves.
type recipient struct {
	label string
	pub   *wrap.PairPublic
	node  bool // a node of the installation, which makes wraps too; false for a recovery recipient
}

// recipientSet is the recipients of the KeyPlan as key@ can use them now.
type recipientSet struct {
	wrap []recipient // every listed recipient that is not withdrawn (withdrawn.go), sorted by label
	self bool        // this node may make a data key: its own pair is listed as a node, so that the others open what it makes
	list wrapList    // what the plan lists, the withdrawn nodes among it
	// makers are the pairs whose wraps are opened, by label (datakeys.go).
	makers map[string]*wrap.PairPublic
	// withdrawn says that this node itself is withdrawn: nobody opens what it makes.
	withdrawn bool
	// pairs is the pairs of the plan, for a look at who was withdrawn since (lookAgain).
	pairs spin.PlanPairs
	// names is the name in the slot map of each node that has one, by the label of its pair.
	names map[string]string
	// events are the audit facts of problems this process has not reported yet. The caller emits them, and not
	// while it holds loadMu: a slow transport must not hold up the loading of keys.
	events []Event
}

// maxRecipients is the most recipients of a plan: a new data key is written with its item and a wrap for each, in one write.
const maxRecipients = store.MaxBatch - 1

// plannedRecipients applies the rules of the recipients to the KeyPlan and returns the list: the labels of pairs, none
// twice. The result is sorted; an error names the index in the document, as store@ does.
func plannedRecipients(plan *configv2alpha1.KeyPlan) ([]string, error) {
	if err := spin.CheckRecipients(plan.GetRecipients()); err != nil {
		return nil, fmt.Errorf("keyplan/default: %w", err)
	}
	if n := len(plan.GetRecipients()); n > maxRecipients {
		return nil, fmt.Errorf("keyplan/default: %d recipients are more than one write of a data key holds, which is %d", n, maxRecipients)
	}
	// Without a list no wrap is listed, so the switch would name every wrap. store@ holds the same rule
	// (actors/store/src/config/rules.rs).
	if plan.GetRemoveUnlistedWraps() && len(plan.GetRecipients()) == 0 {
		return nil, errors.New("keyplan/default: remove_unlisted_wraps needs a list of recipients that is not empty")
	}
	if _, err := planPairs(plan); err != nil {
		return nil, err
	}
	out := slices.Clone(plan.GetRecipients())
	slices.Sort(out)
	return out, nil
}

// planPairs are the pairs of a KeyPlan, after its rules. A plan with no recipients has none.
func planPairs(plan *configv2alpha1.KeyPlan) (spin.PlanPairs, error) {
	pairs, err := spin.CheckPairPlan(plan.GetRecipients(), plan.GetRecoveryKeys(), plan.GetNodeKeys(), plan.GetSlotMap())
	if err != nil {
		return spin.PlanPairs{}, fmt.Errorf("keyplan/default: %w", err)
	}
	return pairs, nil
}

// recipients reads the KeyPlan again and gives its recipients. Every listed recipient has both public halves in the plan,
// so none is missing, and nothing of a certificate in the store is used: a certificate is only compared with the P-384
// halves of the plan, and one whose key is none of them is reported and audited, once. A node that is withdrawn is left out.
func (s *Server) recipients(ctx context.Context) (recipientSet, error) {
	plan, err := readKind(ctx, s, s.plan)
	if err != nil {
		return recipientSet{}, err
	}
	list, err := wrapListOf(plan)
	if err != nil {
		return recipientSet{}, err
	}
	pairs, err := planPairs(plan)
	if err != nil {
		return recipientSet{}, err
	}
	certs, err := s.listCertificates(ctx)
	if err != nil {
		return recipientSet{}, unavailable(reasonStore)
	}
	set := recipientSet{list: list, pairs: pairs, names: slotNames(plan, pairs)}
	if set.makers, err = s.planMakers(plan); err != nil {
		return recipientSet{}, err
	}
	for i, public := range slices.Concat(plan.GetNodeKeys(), plan.GetRecoveryKeys()) {
		p, err := wrap.ParsePairPublic(public)
		if err != nil {
			return recipientSet{}, errors.New("keyd: a pair of the KeyPlan does not parse")
		}
		label := p.Label()
		node := i < len(plan.GetNodeKeys())
		if node {
			set.self = set.self || label == s.pairLabel
		}
		set.wrap = append(set.wrap, recipient{label: label, pub: p, node: node})
	}
	// Every listed recipient or none: the rules of the plan give this, and a wrap set for a part of them is not made.
	if len(set.wrap) != len(plan.GetRecipients()) {
		return recipientSet{}, errors.New("keyd: the KeyPlan has no pair for every listed recipient")
	}
	planned := map[string]bool{}
	for _, p := range slices.Concat(pairs.Recovery, pairs.Nodes) {
		id, err := spkiThumbprint(p.SPKI())
		if err != nil {
			return recipientSet{}, errors.New("keyd: a P-384 half of the KeyPlan does not parse")
		}
		planned[id] = true
	}
	for _, c := range certs {
		if c.id != s.wrappingID && !planned[c.id] {
			set.report("cert:"+c.item+":"+c.id, "certificate-not-listed", c.item, c.id, &s.reported)
		}
	}
	s.warnOwnPair(pairs)
	out, err := s.withdrawnOf(ctx, pairs)
	if err != nil {
		return recipientSet{}, err
	}
	s.withdraw(&set, out)
	slices.SortFunc(set.wrap, func(a, b recipient) int { return strings.Compare(a.label, b.label) })
	return set, nil
}

// slotNames is the name in the slot map of each node of the plan, by the label of its pair.
func slotNames(plan *configv2alpha1.KeyPlan, pairs spin.PlanPairs) map[string]string {
	out := map[string]string{}
	for _, n := range plan.GetSlotMap() {
		for _, k := range n.GetSlots() {
			if p, listed := pairs.NodeOf(k.GetPublicKey()); listed && k.GetPurpose() == wrappingPurpose {
				out[p.Label] = n.GetNode()
			}
		}
	}
	return out
}

// certificate is a wrapping KeyCertificate that parses, with the thumbprint of its key.
type certificate struct {
	item string // the item id, wrapping/<label>
	id   string // the thumbprint of the key
}

// listCertificates lists the wrapping certificates in the store. One that does not parse is skipped and logged.
func (s *Server) listCertificates(ctx context.Context) ([]certificate, error) {
	var out []certificate
	var token string
	for {
		items, next, err := s.certs.List(ctx, "", store.PageSize(200), store.PageToken(token))
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if !strings.HasPrefix(it.ID, certPrefix) || it.Value.GetPurpose() != wrappingPurpose {
				continue
			}
			id, err := spkiThumbprint(it.Value.GetSpkiDer())
			if err != nil {
				slog.Warn("skipping a wrapping certificate that does not parse", "certificate", it.ID)
				continue
			}
			out = append(out, certificate{item: it.ID, id: id})
		}
		if next == "" {
			return out, nil
		}
		token = next
	}
}

// report logs a problem with the recipients and adds its audit fact the first time this process sees it. The fact
// is a refusal of the audit table (key.refuse): failure status and reason "recipient". It carries ids and a field
// path, never a key.
func (r *recipientSet) report(key, what, path, detail string, seen *sync.Map) {
	if _, dup := seen.LoadOrStore(key, struct{}{}); dup {
		return
	}
	slog.Warn("recipient problem", "what", what, "path", path, "detail", detail)
	r.events = append(r.events, Event{
		Action: ActionRefuse, Failure: true, Reason: reasonRecipient,
		Fields: map[string]any{"op": "recipients", "what": what, "path": path, "recipient": detail},
	})
}

// checkRecipients is the part of the check command about the recipients: it reports this node's wrapping key and pair,
// whether the KeyPlan lists the pair, and with --wraps the state of the wraps of every data key. An incomplete wrap set
// fails the check; a node that is not listed yet does not (it is how a node joins: it starts, its pair is read, and the
// list is changed by a reviewed commit). The check writes no audit record: the serving process audits the same finding.
func (s *Server) checkRecipients(ctx context.Context, plan *configv2alpha1.KeyPlan) error {
	out := s.cfg.Out
	if out == nil {
		out = os.Stdout
	}
	list, err := wrapListOf(plan)
	if err != nil {
		return err
	}
	pairs, err := planPairs(plan)
	if err != nil {
		return err
	}
	id, spki, err := s.currentWrappingKey(ctx)
	if err != nil {
		return err
	}
	// This node's pair, read and never made: the serving process makes it.
	var own *wrap.PairPrivate
	var ownErr error
	if id != "" {
		point, err := wrappingPoint(spki)
		if err != nil {
			return err
		}
		if own, ownErr = readPair(s.cfg.StateDir, id, point, s.agree, os.Getuid()); errors.Is(ownErr, errNoPair) {
			ownErr = nil
		}
	}
	ownLabel := ""
	if own != nil {
		ownLabel = own.Public().Label()
	}
	if id == "" {
		_, _ = fmt.Fprintln(out, "wrapping key id: none yet")
	} else {
		// The P-384 half in the key store: a person compares it with the slot map.
		_, _ = fmt.Fprintf(out, "wrapping key id: %s\n", id)
		_, _ = fmt.Fprintf(out, "wrapping public key: %s\n", base64.RawURLEncoding.EncodeToString(spki))
	}
	switch {
	case own != nil:
		// Both public halves, for the KeyPlan (node_keys) and for `store restore prepare --for-node`, and their label, which
		// a person compares.
		_, _ = fmt.Fprintf(out, "pair public key: %s\n", base64.RawURLEncoding.EncodeToString(own.Public().Bytes()))
		_, _ = fmt.Fprintf(out, "pair label: %s\n", ownLabel)
		_, _ = fmt.Fprintf(out, "pair listed: %t\n", list.labels[ownLabel])
	case ownErr == nil:
		_, _ = fmt.Fprintln(out, "pair: none yet")
	}
	// A pair file that key@ would not start on is a failure of the check.
	var problems []error
	if ownErr != nil {
		problems = append(problems, ownErr)
	}

	var recovery []string
	for _, p := range pairs.Recovery {
		recovery = append(recovery, p.Label)
	}
	slices.Sort(recovery)
	if maker := s.restoreMaker(); maker != "" {
		// Not a failure: a data key counts as without a wrap for this node until it has made its own.
		_, _ = fmt.Fprintf(out, "restore not finished: wraps by %s are opened too\n", maker)
		if !slices.Contains(recovery, maker) {
			problems = append(problems, errors.New("the file restore-maker names a pair that recovery_keys of the KeyPlan does not list"))
		}
	}
	_, _ = fmt.Fprintf(out, "recipients listed: %d\n", len(list.labels))
	_, _ = fmt.Fprintf(out, "recovery recipients: %d\n", len(recovery))
	for _, r := range recovery {
		_, _ = fmt.Fprintf(out, "recovery recipient id: %s\n", r)
	}
	gone, err := s.withdrawnOf(ctx, pairs)
	if err != nil {
		return errors.Join(append(problems, errors.New("store@: the withdrawn nodes cannot be listed"))...)
	}
	// Not a failure: the plan still lists it until the reviewed change.
	for _, label := range slices.Sorted(maps.Keys(gone.nodes)) {
		by := "by an entry in the store"
		if gone.nodes[label] {
			by = "by a declaration on this node"
		}
		_, _ = fmt.Fprintf(out, "node withdrawn: %s, %s\n", label, by)
	}
	if !s.cfg.CheckWraps {
		_, _ = fmt.Fprintln(out, "data key wraps: not looked at (check --wraps looks at every tenant)")
		return errors.Join(problems...)
	}
	left := list.without(gone.nodes)
	n, err := s.countWraps(ctx, list, left, ownLabel)
	if err != nil {
		return errors.Join(append(problems, err)...)
	}
	_, _ = fmt.Fprintf(out, "data keys: %d\n", n.keys)
	_, _ = fmt.Fprintf(out, "data keys without a wrap for a listed recipient: %d\n", n.lacking)
	// Not a failure: `boards-key-check` holds the newest time against the backups that the boards record.
	_, _ = fmt.Fprintf(out, "evidence data keys: %d\n", n.evidence)
	_, _ = fmt.Fprintf(out, "evidence data keys that do not say when they were made: %d\n", n.evidenceUndated)
	if !n.evidenceNewest.IsZero() {
		_, _ = fmt.Fprintf(out, "newest evidence data key made at: %d (%s)\n", n.evidenceNewest.Unix(), n.evidenceNewest.UTC().Format(time.RFC3339))
	}
	if n.lacking > 0 {
		err := fmt.Errorf("the wrap set is incomplete: %d data keys have no wrap for a listed recipient", n.lacking)
		if n.closed > 0 {
			err = fmt.Errorf("%w; %d data keys have no wrap that this release opens: open them with the release that made their wraps", err, n.closed)
		}
		problems = append(problems, err)
	}
	if n.noItem > 0 {
		problems = append(problems, fmt.Errorf("%d data keys have wraps and not the item of the key itself: they are being erased, or the item is gone", n.noItem))
	}
	if n.noWrap > 0 {
		problems = append(problems, fmt.Errorf("%d data keys have the item of the key itself and no wrap at all: nobody can open them, and no new key is made in their place", n.noWrap))
	}
	// Not a failure: it says when a node may leave the plan. With one node the count says nothing.
	for _, node := range slices.Sorted(maps.Keys(left.nodes)) {
		if len(left.nodes) > 1 {
			_, _ = fmt.Fprintf(out, "data keys that would be lost if the node %s left now: %d\n", node, n.alone[node])
		}
	}
	// Not a failure: they are what stays when a recipient leaves the list, until the KeyPlan says to remove them.
	_, _ = fmt.Fprintf(out, "wraps for or by unlisted pairs: %d\n", n.unlisted)
	_, _ = fmt.Fprintf(out, "data keys with a wrap for or by an unlisted pair: %d\n", n.leftover)
	_, _ = fmt.Fprintf(out, "data keys with an unlisted wrap that this node cannot compare: %d\n", n.unproved)
	_, _ = fmt.Fprintf(out, "unlisted wraps are removed: %t\n", list.remove)
	if list.remove && n.leftover > n.unproved {
		// The check opens no key, so it cannot see that this node's own wrap does not open.
		_, _ = fmt.Fprintln(out, "unlisted wraps that stay for more than an hour: look for key.refuse with op rewrap in the audit log")
	}
	// Not a failure either: an older release left them, and key@ never touches one.
	_, _ = fmt.Fprintf(out, "wraps of a form that this release does not open: %d\n", n.otherForm)
	return errors.Join(problems...)
}

// wrappingPoint is the public key of the wrapping key, as a pair takes it.
func wrappingPoint(spki []byte) (*ecdh.PublicKey, error) {
	pub, err := parseP384(spki)
	if err != nil {
		return nil, err
	}
	return pub.ECDH()
}

// currentWrappingKey asks the key store for the wrapping public key without making one, and gives its id and its
// SubjectPublicKeyInfo. An empty id means the key store has none yet.
func (s *Server) currentWrappingKey(ctx context.Context) (id string, spki []byte, err error) {
	res, err := s.driver.PublicKey(ctx, connect.NewRequest(&keyv1alpha1.PublicKeyRequest{Purpose: wrappingPurpose}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return "", nil, nil
		}
		return "", nil, fmt.Errorf("key-store driver public key: %w", err)
	}
	id, err = spkiThumbprint(res.Msg.GetSpkiDer())
	return id, res.Msg.GetSpkiDer(), err
}
