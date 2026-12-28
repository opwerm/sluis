package keyd

import (
	"bytes"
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

	"connectrpc.com/connect"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	spin "sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/store"
)

// Who may receive a wrap (ADR 0006): the recipients are the signed list in the KeyPlan and no one else. In a plan of
// thumbprints each is the RFC 7638 thumbprint of a node's wrapping public key or of a backup recovery key. The
// KeyCertificate items in the store are not signed. They only supply the public key of a node that the list already
// names, and a certificate is used only when the thumbprint of its key equals a listed id (REQ-KEYS-075). The public key
// of a recovery recipient comes from the KeyPlan itself (recovery_keys), never from the store.
//
// A KeyPlan may name pairs instead (ADR 0101; pinrelease.CheckPairPlan has its rules). Then each recipient is the label
// of a pair, both public halves of every recipient come from the KeyPlan (node_keys, recovery_keys) and none from the
// store, and every wrap that is made is a wrap for a pair. The form of what key@ writes follows the plan; it opens both
// forms under both plans (datakeys.go).

// reasonRecipient is the reason of an audit fact about the recipients: a certificate that is not used, or a listed
// recipient that has no key.
const reasonRecipient = "recipient"

// recipient is one that may open data keys: its id in the KeyPlan, its label in a wrap's address and its public key, of
// one of the two forms.
type recipient struct {
	id    string // as the KeyPlan lists it: a thumbprint, or the label of a pair
	label string // the recipient part of the wrap's id: derived from a thumbprint (recipientLabel), or the pair's label
	pub   *ecdh.PublicKey
	pq    *wrap.PairPublic // set for a pair, and then pub is nil
}

// recipientSet is the recipients of the KeyPlan as key@ can use them now.
type recipientSet struct {
	wrap    []recipient // listed, with a key whose thumbprint matches, sorted by label
	missing []string    // listed ids that no key was found for, sorted
	self    bool        // this node's own wrapping key is listed
	list    wrapList    // every listed recipient, those with no key too
	// events are the audit facts of problems this process has not reported yet. The caller emits them, and not
	// while it holds loadMu: a slow transport must not hold up the loading of keys.
	events []Event
}

// plannedRecipients applies the rules of the recipients to the KeyPlan, of either form, and returns the list: each a
// thumbprint or the label of a pair, none twice. The result is sorted; an error names the index in the document, as
// store@ does.
func plannedRecipients(plan *configv2alpha1.KeyPlan) ([]string, error) {
	if err := spin.CheckRecipients(plan.GetRecipients()); err != nil {
		return nil, fmt.Errorf("keyplan/default: %w", err)
	}
	// Without a list no wrap is listed, so the switch would name every wrap. store@ holds the same rule
	// (actors/store/src/config/rules.rs).
	if plan.GetRemoveUnlistedWraps() && len(plan.GetRecipients()) == 0 {
		return nil, errors.New("keyplan/default: remove_unlisted_wraps needs a list of recipients that is not empty")
	}
	pairs, err := planPairs(plan)
	if err != nil {
		return nil, err
	}
	if pairs == nil {
		if _, err := recoveryRecipients(plan); err != nil {
			return nil, err
		}
	}
	out := slices.Clone(plan.GetRecipients())
	slices.Sort(out)
	return out, nil
}

// planPairs are the pairs of a KeyPlan that names pairs, after its rules; nil for a plan of the older form.
func planPairs(plan *configv2alpha1.KeyPlan) (*spin.PlanPairs, error) {
	if !spin.NamesPairs(plan.GetRecipients(), plan.GetRecoveryKeys(), plan.GetNodeKeys()) {
		return nil, nil
	}
	pairs, err := spin.CheckPairPlan(plan.GetRecipients(), plan.GetRecoveryKeys(), plan.GetNodeKeys(), plan.GetSlotMap())
	if err != nil {
		return nil, fmt.Errorf("keyplan/default: %w", err)
	}
	return &pairs, nil
}

// p384SPKILen is the length of the SubjectPublicKeyInfo of a P-384 key with its point uncompressed, the one encoding
// that is taken, as store@ takes it: a key has one spelling, so a key that is listed twice is seen.
const p384SPKILen = 120

// recoveryRecipients reads recovery_keys of the KeyPlan: the public key of each backup recovery recipient, by its
// thumbprint. Each is a P-384 key, listed once, not the key of a node in the slot map, and its thumbprint is in
// recipients, which stays the one list of who may receive a wrap. An error names the index in the document, as
// store@ does, and never a key.
func recoveryRecipients(plan *configv2alpha1.KeyPlan) (map[string]*ecdh.PublicKey, error) {
	out := map[string]*ecdh.PublicKey{}
	for i, der := range plan.GetRecoveryKeys() {
		refused := func(rule string) error {
			return fmt.Errorf("keyplan/default: recovery_keys[%d] %s", i, rule)
		}
		pub, err := parseP384(der)
		if err != nil || len(der) != p384SPKILen {
			return nil, refused("is not the SubjectPublicKeyInfo of a P-384 public key")
		}
		ek, err := pub.ECDH()
		if err != nil {
			return nil, refused("is not the SubjectPublicKeyInfo of a P-384 public key")
		}
		id, err := thumbprint(pub)
		if err != nil {
			return nil, refused("is not the SubjectPublicKeyInfo of a P-384 public key")
		}
		if _, dup := out[id]; dup {
			return nil, refused("is listed twice")
		}
		for _, n := range plan.GetSlotMap() {
			if slices.ContainsFunc(n.GetSlots(), func(k *configv2alpha1.SlotKey) bool { return bytes.Equal(k.GetPublicKey(), der) }) {
				return nil, refused("is the key of a node in the slot map")
			}
		}
		if !slices.Contains(plan.GetRecipients(), id) {
			return nil, refused("has a thumbprint that recipients does not list")
		}
		out[id] = ek
	}
	return out, nil
}

// derivedLabelLen is the length of recipientLabel: the base32 of 32 bytes.
const derivedLabelLen = 52

// legacyLabels returns the recipient labels of the wraps that are not of the derived form. Wraps made before the
// label was derived from the listed id carry <node>-<hash>; key@ finds none of them for itself, so it neither opens
// those keys nor makes new ones beside them, and the cause must be said.
func legacyLabels(items []wrapItem) []string {
	var out []string
	for _, it := range items {
		if _, l, ok := parseWrapID(it.ID); ok && len(l) != derivedLabelLen && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	slices.Sort(out)
	return out
}

// legacyRemedy says what to do about wraps under the old label format.
const legacyRemedy = "key@ cannot open them: delete those DataKeyWrap items (or purge the installation's state) and restart, so that the data keys are made again"

// warnLegacy logs, once for each label, that wraps under the old label format exist. The label is public.
func (s *Server) warnLegacy(labels []string) {
	for _, l := range labels {
		if _, dup := s.reported.LoadOrStore("legacy:"+l, struct{}{}); !dup {
			slog.Warn("wraps under the old recipient label format exist; "+legacyRemedy, "label", l)
		}
	}
}

// recipients reads the KeyPlan again and finds the public key of each listed recipient. This node's own key is
// known from the key store, and the others come from the KeyCertificate items wrapping/*, each used only when the
// thumbprint of its key is listed. A certificate that is not listed or does not fit is refused and audited, once.
// A listed recipient with no key is reported and audited, once for each set of them; the wrap set is incomplete
// until the key appears, and it is never completed with a key the list does not name.
func (s *Server) recipients(ctx context.Context) (recipientSet, error) {
	plan, err := readKind(ctx, s, s.plan)
	if err != nil {
		return recipientSet{}, err
	}
	listed, err := plannedRecipients(plan)
	if err != nil {
		return recipientSet{}, err
	}
	pairs, err := planPairs(plan)
	if err != nil {
		return recipientSet{}, err
	}
	var recovery map[string]*ecdh.PublicKey
	if pairs == nil {
		if recovery, err = recoveryRecipients(plan); err != nil {
			return recipientSet{}, err
		}
	}
	certs, err := s.listCertificates(ctx)
	if err != nil {
		return recipientSet{}, unavailable(reasonStore)
	}
	list, err := wrapListOf(plan)
	if err != nil {
		return recipientSet{}, err
	}
	if pairs != nil {
		return s.pairRecipients(plan, pairs, listed, certs, list)
	}
	set := recipientSet{list: list}
	found := map[string]bool{}
	if slices.Contains(listed, s.wrappingID) {
		set.self = true
		found[s.wrappingID] = true
		set.wrap = append(set.wrap, recipient{id: s.wrappingID, label: s.recipient, pub: s.wrappingPub})
	}
	// The recovery recipients, from the KeyPlan alone. They are found before the certificates are read, so a
	// certificate in the store for one of these ids is ignored.
	for id, pub := range recovery {
		if !found[id] {
			found[id] = true
			set.wrap = append(set.wrap, recipient{id: id, label: recipientLabel(id), pub: pub})
		}
	}
	for _, c := range certs {
		if c.id == s.wrappingID {
			continue // this node's own key is not taken from the store
		}
		switch {
		case !slices.Contains(listed, c.id):
			set.report("cert:"+c.item+":"+c.id, "certificate-not-listed", c.item, c.id, &s.reported)
		case !c.canonical || found[c.id]:
			// A certificate for a listed key under another label is ignored: the label is the one every node derives
			// from the listed id, and a stray one must not choose the address of a wrap.
		default:
			found[c.id] = true
			set.wrap = append(set.wrap, recipient{id: c.id, label: c.label, pub: c.pub})
		}
	}
	for _, id := range listed {
		if !found[id] {
			set.missing = append(set.missing, id)
		}
	}
	// One fact for each listed recipient that has no key, not one for the list: a record string holds 1024 bytes, and the
	// thumbprints of 24 recipients joined are longer, so the fact for a big enough list would be refused and lost. Each is
	// reported once, as before, so the facts are as many as the recipients and no more.
	for _, id := range set.missing {
		set.report("missing:"+id, "recipient-has-no-key", "keyplan.recipients", id, &s.reported)
	}
	slices.SortFunc(set.wrap, func(a, b recipient) int { return strings.Compare(a.label, b.label) })
	if len(set.wrap) > store.MaxBatch {
		return recipientSet{}, errors.New("keyd: more recipients than one batch holds")
	}
	return set, nil
}

// pairRecipients is the recipients of a plan of pairs. Every listed recipient has both public halves in the plan, so none
// is missing, and nothing of a certificate in the store is used: a certificate is only compared with the P-384 halves of
// the plan, and one whose key is none of them is reported.
func (s *Server) pairRecipients(plan *configv2alpha1.KeyPlan, pairs *spin.PlanPairs, listed []string, certs []certificate, list wrapList) (recipientSet, error) {
	set := recipientSet{list: list}
	for _, public := range slices.Concat(plan.GetRecoveryKeys(), plan.GetNodeKeys()) {
		p, err := wrap.ParsePairPublic(public)
		if err != nil {
			return recipientSet{}, errors.New("keyd: a pair of the KeyPlan does not parse")
		}
		label := p.Label()
		set.self = set.self || label == s.pairLabel
		set.wrap = append(set.wrap, recipient{id: label, label: label, pq: p})
	}
	// Every listed recipient or none: the rules of the plan give this, and a wrap set for a part of them is not made.
	if len(set.wrap) != len(listed) {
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
	slices.SortFunc(set.wrap, func(a, b recipient) int { return strings.Compare(a.label, b.label) })
	if len(set.wrap) > store.MaxBatch {
		return recipientSet{}, errors.New("keyd: more recipients than one batch holds")
	}
	return set, nil
}

// certificate is a wrapping KeyCertificate that parses, with the thumbprint of its key.
type certificate struct {
	item      string // the item id, wrapping/<label>
	id        string // the thumbprint of the key
	label     string // recipientLabel of id
	canonical bool   // the item id and the certificate's recipient are that label
	pub       *ecdh.PublicKey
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
			pub, err := parseP384(it.Value.GetSpkiDer())
			if err != nil {
				slog.Warn("skipping a wrapping certificate that does not parse", "certificate", it.ID)
				continue
			}
			ek, err := pub.ECDH()
			if err != nil {
				continue
			}
			id, err := thumbprint(pub)
			if err != nil {
				continue
			}
			label := recipientLabel(id)
			out = append(out, certificate{
				item: it.ID, id: id, label: label, pub: ek,
				canonical: it.ID == certPrefix+label && it.Value.GetRecipient() == label,
			})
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

// checkRecipients is the part of the check command about the recipients: it reports this node's wrapping key id,
// whether the KeyPlan lists it, and the listed recipients that have no key. An incomplete wrap set fails the check;
// a node that is not listed yet does not (it is how a node joins: it starts, its id is read, and the list is
// changed by a reviewed commit). The check writes no audit record: the serving process audits the same finding.
func (s *Server) checkRecipients(ctx context.Context, plan *configv2alpha1.KeyPlan, defaultTenant string) error {
	out := s.cfg.Out
	if out == nil {
		out = os.Stdout
	}
	listed, err := plannedRecipients(plan)
	if err != nil {
		return err
	}
	id, spki, err := s.currentWrappingKey(ctx)
	if err != nil {
		return err
	}
	pairs, err := planPairs(plan)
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
		_, _ = fmt.Fprintf(out, "wrapping key id: %s\n", id)
		// The public key too, always: `store restore prepare --for-node` reads it, from a node whose store is not up.
		_, _ = fmt.Fprintf(out, "wrapping public key: %s\n", base64.RawURLEncoding.EncodeToString(spki))
		listedOwn := slices.Contains(listed, id)
		if pairs != nil {
			listedOwn = own != nil && slices.Contains(listed, ownLabel)
		}
		_, _ = fmt.Fprintf(out, "wrapping key listed: %t\n", listedOwn)
	}
	switch {
	case own != nil:
		// Both public halves, for the KeyPlan (node_keys), and their label, which a person compares.
		_, _ = fmt.Fprintf(out, "pair public key: %s\n", base64.RawURLEncoding.EncodeToString(own.Public().Bytes()))
		_, _ = fmt.Fprintf(out, "pair label: %s\n", ownLabel)
		_, _ = fmt.Fprintf(out, "pair listed: %t\n", slices.Contains(listed, ownLabel))
	case ownErr == nil:
		_, _ = fmt.Fprintln(out, "pair: none yet")
	}
	// A pair file that key@ would not start on is a failure of the check.
	var problems []error
	if ownErr != nil {
		problems = append(problems, ownErr)
	}

	// The recovery recipients, and the listed recipients that have no key: in a plan of pairs the plan holds every key.
	var recovery, missing []string
	// older is, in a plan of pairs, the label of the older form for the label of each listed pair.
	older := map[string]string{}
	if pairs != nil {
		for _, p := range pairs.Recovery {
			recovery = append(recovery, p.Label)
		}
		for _, p := range slices.Concat(pairs.Recovery, pairs.Nodes) {
			thumb, err := spkiThumbprint(p.SPKI())
			if err != nil {
				return errors.Join(append(problems, errors.New("keyplan/default: a P-384 half does not parse"))...)
			}
			older[p.Label] = recipientLabel(thumb)
		}
	} else {
		keys, err := recoveryRecipients(plan)
		if err != nil {
			return errors.Join(append(problems, err)...)
		}
		recovery = slices.Collect(maps.Keys(keys))
		certs, err := s.listCertificates(ctx)
		if err != nil {
			return errors.Join(append(problems, errors.New("store@: the wrapping certificates cannot be listed"))...)
		}
		for _, l := range listed {
			if l == id || keys[l] != nil || slices.ContainsFunc(certs, func(c certificate) bool { return c.id == l && c.canonical }) {
				continue
			}
			missing = append(missing, l)
		}
	}
	slices.Sort(recovery)
	_, _ = fmt.Fprintf(out, "recipients listed: %d\n", len(listed))
	_, _ = fmt.Fprintf(out, "recovery recipients: %d\n", len(recovery))
	for _, r := range recovery {
		_, _ = fmt.Fprintf(out, "recovery recipient id: %s\n", r)
	}
	if len(missing) > 0 {
		problems = append(problems, fmt.Errorf("the wrap set is incomplete: %d listed recipients have no key (%s)", len(missing), strings.Join(missing, " ")))
	}
	var old []string
	if s.cfg.CheckWraps {
		list, err := wrapListOf(plan)
		if err != nil {
			return errors.Join(append(problems, err)...)
		}
		ownOlder := ""
		if id != "" {
			ownOlder = recipientLabel(id)
		}
		listedLabel, otherLabel := list.ownLabels(ownOlder, ownLabel)
		n, err := s.countWraps(ctx, list, older, listedLabel, otherLabel)
		if err != nil {
			return errors.Join(append(problems, err)...)
		}
		_, _ = fmt.Fprintf(out, "data keys: %d\n", n.keys)
		_, _ = fmt.Fprintf(out, "data keys without a wrap for a listed recipient: %d\n", n.lacking)
		if pairs != nil {
			_, _ = fmt.Fprintf(out, "data keys with only an older wrap for a listed recipient: %d\n", n.onlyOlder)
		}
		if n.lacking > 0 {
			problems = append(problems, fmt.Errorf("the wrap set is incomplete: %d data keys have no wrap for a listed recipient", n.lacking))
		}
		// Not a failure: they are what stays when a recipient leaves the list, until the KeyPlan says to remove them.
		_, _ = fmt.Fprintf(out, "wraps for unlisted recipients: %d\n", n.unlisted)
		_, _ = fmt.Fprintf(out, "data keys with a wrap for an unlisted recipient: %d\n", n.leftover)
		_, _ = fmt.Fprintf(out, "data keys with an unlisted wrap that this node cannot compare: %d\n", n.unproved)
		_, _ = fmt.Fprintf(out, "unlisted wraps are removed: %t\n", list.remove)
		if list.remove && n.leftover > n.unproved {
			// The check opens no key, so it cannot see that two wraps hold different keys.
			_, _ = fmt.Fprintln(out, "unlisted wraps that stay for more than an hour: look for key.refuse with op rewrap in the audit log")
		}
		old = n.legacy
	} else {
		_, _ = fmt.Fprintln(out, "data key wraps: not looked at (check --wraps looks at every tenant)")
		// The wraps of the boundary's own keys and of the default tenant alone, for the old label format.
		for _, t := range slices.Compact([]string{"", defaultTenant}) {
			items, err := s.listWraps(ctx, t, "")
			if err != nil {
				return errors.New("store@: the wraps cannot be listed")
			}
			old = append(old, legacyLabels(items)...)
		}
	}
	slices.Sort(old)
	if old = slices.Compact(old); len(old) > 0 {
		problems = append(problems, fmt.Errorf("wraps exist under the old recipient label format (%s): %s", strings.Join(old, " "), legacyRemedy))
	}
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
