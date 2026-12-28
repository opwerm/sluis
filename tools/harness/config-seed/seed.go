package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sluis.id/kits/go/configpayload"
	"sluis.id/kits/go/registry"
	"sluis.id/tools/internal/jsondoc"
)

// Options say what to seed and where to put it.
type Options struct {
	ConfigDir         string // the config sources
	BootstrapTemplate string // the bootstrap file that is copied to BootstrapOut; empty: no bootstrap file is written
	Out               string // receives <segment>.jws, each the plain document of its kind
	BootstrapOut      string // the bootstrap file to write; empty: none
	// Recipients are the thumbprints put into the KeyPlan's list of wrap recipients (ADR 0006, "Who may receive a
	// wrap"). The source key-plan.json holds the empty list `recipients` in its item `default`; with recipients, that
	// list is filled, and a source without it is an error.
	Recipients []string
	// RecoveryKeys are the public keys of the backup recovery recipients, each in base64url without padding, put into the
	// KeyPlan's list `recovery_keys` (ADR 0006, "The backup recovery key"): a SubjectPublicKeyInfo of a P-384 key, whose
	// thumbprint is one of Recipients (store@ and key@ check that), or a public pair (ADR 0101), whose label this tool
	// computes and lists.
	RecoveryKeys []string
	// NodeKeys are the public pairs of the nodes, each in base64url without padding, put into the KeyPlan's list
	// `node_keys`. With pairs, `recipients` is computed from NodeKeys and the pairs of RecoveryKeys and none is given.
	NodeKeys []string
	// BackupKeys are lines `<role> <public pair>`. Each replaces the P-384 key of its role in the BackupPlan.
	BackupKeys []string
	// RemoveUnlistedWraps sets `remove_unlisted_wraps` of the KeyPlan: key@ then deletes the wraps of the data keys for a
	// recipient that the plan does not list. It needs a recipient in the input: the loader refuses it beside an empty list.
	RemoveUnlistedWraps bool
	// Subjects are the values of the upstream's subject claim of the test users, by user name. A source names a test
	// user's account by the placeholder {{sub:<user>}}, because the identity provider makes the value when it imports
	// its realm (REQ-SUBJ-044: the binding is by `sub`, never by the user name). Each placeholder is replaced with the
	// user's value; a placeholder with no value, and a value that no placeholder names, are errors.
	Subjects map[string]string
	// SlotMap is the slot map of the KeyPlan (ADR 0006, "The slot plan"; D20b): one entry per node, each the JSON object
	// that the node's key@ check prints after "slot map: ". The source holds the empty list `slot_map` in its item
	// `default`; with entries, that list is filled, and a source without it is an error.
	SlotMap []string
}

// sources are the extensions of a config source: JSON in the Protobuf JSON mapping for the kinds of items (ADR 0066), Cedar
// text for a policy, and YAML for policy's grant vocabulary, which is an opaque document of its own format.
var sources = []string{".json", ".cedar", ".yaml"}

// formatOf says whether a source of the kind may have the extension: a kind of items is JSON, and the opaque kinds keep
// their own formats. A YAML source of a kind of items is the format before ADR 0066 and is refused, so that it is converted
// (tools/configjson) and not seeded as it is.
func formatOf(kind, ext string) error {
	want := ".json"
	switch kind {
	case "Policy", "RegulatedPartyPolicy":
		want = ".cedar"
	case "GrantVocabulary":
		want = ".yaml"
	}
	if ext != want {
		return fmt.Errorf("a source of %s is %s, not %s (ADR 0066; convert a YAML source with tools/configjson)", kind, want, ext)
	}
	return nil
}

// Run writes every source of the config directory as the plain document of its kind, and copies the bootstrap file. No
// document is signed: what is written is the payload itself, and what makes it trustworthy is who may write the directory
// (the delivery path). It returns the names of the documents.
func Run(o Options) ([]string, error) {
	entries, err := os.ReadDir(o.ConfigDir)
	if err != nil {
		return nil, fmt.Errorf("config directory: %w", err)
	}
	if err := os.MkdirAll(o.Out, 0o755); err != nil { //nolint:gosec // the documents are read by the file driver, which runs as another user
		return nil, err
	}
	// The input is judged before anything is written.
	in, err := readKeyInput(o)
	if err != nil {
		return nil, err
	}
	if o.RemoveUnlistedWraps && len(o.Recipients)+len(in.labels) == 0 {
		return nil, errors.New("the wraps of unlisted recipients are removed only by a KeyPlan that lists recipients, and the input names none")
	}
	keys, err := backupKeys(o.BackupKeys)
	if err != nil {
		return nil, err
	}
	if in.form == formP384 && len(keys) > 0 {
		return nil, errors.New("the BackupPlan and the KeyPlan change together: the KeyPlan gets P-384 keys, and the backup keys are pairs")
	}
	if len(keys) > 0 && !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == "backup-plan.json" }) {
		return nil, errors.New("backup keys are given, and the config directory has no backup-plan.json")
	}
	var names []string
	used := map[string]bool{}
	type document struct {
		segment string
		payload []byte
	}
	var documents []document
	for _, e := range entries {
		ext := filepath.Ext(e.Name())
		if e.IsDir() || !slices.Contains(sources, ext) {
			continue
		}
		payload, err := os.ReadFile(filepath.Join(o.ConfigDir, e.Name()))
		if err != nil {
			return nil, err
		}
		// A source is a plain document: a JWS is never passed on as one.
		if err := configpayload.RefuseSigned(payload); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		segment := strings.TrimSuffix(e.Name(), ext)
		// The file's name is the kind's segment (the file driver reads `<segment>.jws`).
		k, ok := registry.KindBySegment(segment)
		if !ok || k.Class != "config" {
			return nil, fmt.Errorf("%s: %q is not the segment of a config kind", e.Name(), segment)
		}
		if err := formatOf(k.Name, ext); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if ext == ".json" {
			payload, err = fillJSON(payload, segment, o, in, keys, used)
		} else {
			payload, err = WithSubjects(payload, o.Subjects, used)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		documents = append(documents, document{segment, payload})
	}
	// Written only when every document passed: the KeyPlan and the BackupPlan arrive together or not at all.
	for _, d := range documents {
		// 0644: the file driver runs as another user than the one that seeds, and a config document is not secret.
		if err := writeAtomic(filepath.Join(o.Out, d.segment+".jws"), d.payload, 0o644); err != nil {
			return nil, err
		}
		names = append(names, d.segment+".jws")
	}
	for _, u := range slices.Sorted(maps.Keys(o.Subjects)) {
		if !used[u] {
			return nil, fmt.Errorf("a subject is given for %q, and no source names {{sub:%s}}", u, u)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%s holds no source (%s): nothing was seeded", o.ConfigDir, strings.Join(sources, ", "))
	}
	if o.BootstrapOut != "" {
		if o.BootstrapTemplate == "" {
			return nil, errors.New("-bootstrap-out needs the -bootstrap file to copy")
		}
		tpl, err := os.ReadFile(o.BootstrapTemplate)
		if err != nil {
			return nil, fmt.Errorf("bootstrap template: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(o.BootstrapOut), 0o755); err != nil { //nolint:gosec // the bootstrap file pins no key and holds no secret
			return nil, err
		}
		if err := writeAtomic(o.BootstrapOut, tpl, 0o644); err != nil {
			return nil, err
		}
	}
	return names, nil
}

// fillJSON fills a JSON source structurally: the recipients, the switch and the slot map of the KeyPlan, and
// the subjects of the test users in every string. A source that nothing changes is written as it is, byte for byte; a changed
// one is written again in the layout of the committed sources (tools/internal/jsondoc).
func fillJSON(source []byte, segment string, o Options, in keyInput, keys map[string][]byte, used map[string]bool) ([]byte, error) {
	doc, err := jsondoc.Parse(source)
	if err != nil {
		return nil, err
	}
	changed := false
	if segment == "key-plan" && len(o.Recipients) > 0 {
		if err := withRecipients(doc, o.Recipients); err != nil {
			return nil, err
		}
		changed = true
	}
	if segment == "key-plan" && len(o.RecoveryKeys) > 0 && in.form == formP384 {
		if err := withRecoveryKeys(doc, o.RecoveryKeys); err != nil {
			return nil, err
		}
		changed = true
	}
	if segment == "key-plan" && in.form == formPairs {
		if err := withPairs(doc, in); err != nil {
			return nil, err
		}
		changed = true
	}
	if segment == "key-plan" && o.RemoveUnlistedWraps {
		if err := withRemoval(doc); err != nil {
			return nil, err
		}
		changed = true
	}
	if segment == "key-plan" && len(o.SlotMap) > 0 {
		if err := withSlotMap(doc, o.SlotMap); err != nil {
			return nil, err
		}
		changed = true
	}
	if segment == "key-plan" && in.form == formPairs {
		if err := checkPairPlan(doc, in); err != nil {
			return nil, err
		}
	}
	if segment == "backup-plan" {
		filled, err := fillBackupPlan(doc, keys, in.form)
		if err != nil {
			return nil, err
		}
		changed = changed || filled
	}
	filled, n, err := subjectsIn(doc, o.Subjects, used)
	if err != nil {
		return nil, err
	}
	if !changed && n == 0 {
		return source, nil
	}
	return jsondoc.Marshal(filled), nil
}

// defaultItem returns the item `default` of a document of a singleton kind.
func defaultItem(doc jsondoc.Value) (*jsondoc.Object, error) {
	top, ok := doc.(*jsondoc.Object)
	if !ok {
		return nil, errors.New("the source is not an object of items")
	}
	v, _ := top.Get("default")
	item, ok := v.(*jsondoc.Object)
	if !ok {
		return nil, errors.New("the source has no item default")
	}
	return item, nil
}

// emptyList returns the item `default` of the source, which must hold the member key as an empty list: the harness fills
// that list, and the source and the harness must not drift apart unseen.
func emptyList(doc jsondoc.Value, key string) (*jsondoc.Object, error) {
	item, err := defaultItem(doc)
	if err != nil {
		return nil, err
	}
	v, ok := item.Get(key)
	if l, isList := v.(jsondoc.Array); !ok || !isList || len(l) != 0 {
		return nil, fmt.Errorf("the source has no empty list %q in its item default", key)
	}
	return item, nil
}

// thumbprintPattern is an RFC 7638 thumbprint of SHA-256: 43 characters of unpadded base64url.
var thumbprintPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// WithRecipients returns the KeyPlan source with its empty list of wrap recipients filled with ids. It is an error when an
// id is not a thumbprint, when one is listed twice, or when the source has no empty list to fill.
func WithRecipients(source []byte, ids []string) ([]byte, error) {
	doc, err := jsondoc.Parse(source)
	if err != nil {
		return nil, err
	}
	if err := withRecipients(doc, ids); err != nil {
		return nil, err
	}
	return jsondoc.Marshal(doc), nil
}

func withRecipients(doc jsondoc.Value, ids []string) error {
	seen := map[string]bool{}
	list := jsondoc.Array{}
	for _, id := range ids {
		if !thumbprintPattern.MatchString(id) {
			return errors.New("a recipient is not an RFC 7638 thumbprint")
		}
		if seen[id] {
			return errors.New("a recipient is listed twice")
		}
		seen[id] = true
		list = append(list, id)
	}
	item, err := emptyList(doc, "recipients")
	if err != nil {
		return err
	}
	item.Set("recipients", list)
	return nil
}

// base64urlPattern is unpadded base64url, the form of a byte field of the KeyPlan.
var base64urlPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// withRecoveryKeys sets the list `recovery_keys` of the KeyPlan, which the source does not have or has empty. It is an
// error when a key is not unpadded base64url, when one is listed twice, or when the source lists one already.
func withRecoveryKeys(doc jsondoc.Value, keys []string) error {
	item, err := defaultItem(doc)
	if err != nil {
		return err
	}
	if v, ok := item.Get("recovery_keys"); ok {
		if l, isList := v.(jsondoc.Array); !isList || len(l) != 0 {
			return errors.New("the source's list \"recovery_keys\" is not empty")
		}
	}
	seen := map[string]bool{}
	list := jsondoc.Array{}
	for _, k := range keys {
		if !base64urlPattern.MatchString(k) {
			return errors.New("a recovery key is not base64url without padding")
		}
		if seen[k] {
			return errors.New("a recovery key is listed twice")
		}
		seen[k] = true
		list = append(list, k)
	}
	item.Set("recovery_keys", list)
	return nil
}

// withRemoval sets the switch `remove_unlisted_wraps` of the KeyPlan, which the source does not have: whether wraps are
// deleted is said by the run and never by a committed source.
func withRemoval(doc jsondoc.Value) error {
	item, err := defaultItem(doc)
	if err != nil {
		return err
	}
	if _, ok := item.Get("remove_unlisted_wraps"); ok {
		return errors.New("the source sets \"remove_unlisted_wraps\" itself")
	}
	item.Set("remove_unlisted_wraps", true)
	return nil
}

// subjectPlaceholder is a test user's account in a source: {{sub:<user>}}, the user name as the identity provider has it.
var subjectPlaceholder = regexp.MustCompile(`\{\{sub:([a-z][a-z0-9_-]{0,63})\}\}`)

// subjectPattern is the value a placeholder may become: at most 255 characters (the bound of a subject value, ADR 0019)
// from a set that needs no escaping in a Cedar string literal or a JSON string. Keycloak's `sub` is a UUID.
var subjectPattern = regexp.MustCompile(`^[A-Za-z0-9._~:@-]{1,255}$`)

// WithSubjects returns the text of a source (a Cedar policy) with every {{sub:<user>}} replaced by subjects[user], and marks
// each user it replaced in used. A placeholder whose user has no value, and a value outside subjectPattern, are errors: an
// unfilled binding must not be seeded, and a value must not be able to change the text around it. A JSON source is filled
// by its strings instead (fillJSON).
func WithSubjects(source []byte, subjects map[string]string, used map[string]bool) ([]byte, error) {
	out, _, err := fillSubjects(string(source), subjects, used)
	return []byte(out), err
}

// fillSubjects replaces the placeholders of one text and says how many it replaced.
func fillSubjects(text string, subjects map[string]string, used map[string]bool) (string, int, error) {
	var bad error
	n := 0
	out := subjectPlaceholder.ReplaceAllStringFunc(text, func(m string) string {
		user := subjectPlaceholder.FindStringSubmatch(m)[1]
		v, ok := subjects[user]
		switch {
		case bad != nil:
		case !ok:
			bad = fmt.Errorf("{{sub:%s}} has no subject; give the harness the user's sub (-subjects)", user)
		case !subjectPattern.MatchString(v):
			bad = fmt.Errorf("the subject of %q is not 1 to 255 characters of [A-Za-z0-9._~:@-]", user)
		default:
			used[user] = true
			n++
			return v
		}
		return m
	})
	if bad != nil {
		return "", 0, bad
	}
	if strings.Contains(out, "{{sub:") {
		return "", 0, errors.New("a {{sub:...}} placeholder is not of the form {{sub:<user>}}")
	}
	return out, n, nil
}

// subjectsIn fills the placeholders of every string of a JSON source, keys left alone, and says how many it replaced.
func subjectsIn(v jsondoc.Value, subjects map[string]string, used map[string]bool) (jsondoc.Value, int, error) {
	switch t := v.(type) {
	case string:
		return fillSubjects(t, subjects, used)
	case *jsondoc.Object:
		total := 0
		for i := range t.Members {
			nv, n, err := subjectsIn(t.Members[i].Value, subjects, used)
			if err != nil {
				return nil, 0, err
			}
			t.Members[i].Value, total = nv, total+n
		}
		return t, total, nil
	case jsondoc.Array:
		total := 0
		for i := range t {
			nv, n, err := subjectsIn(t[i], subjects, used)
			if err != nil {
				return nil, 0, err
			}
			t[i], total = nv, total+n
		}
		return t, total, nil
	}
	return v, 0, nil
}

// WithSlotMap returns the KeyPlan source with its empty slot map filled with the entries, each a JSON object of one line as
// key@'s check prints it. An entry must be an object with a node and a list of slots, and a node is listed once; what the
// slots say is checked by store@ and key@ when they read the KeyPlan.
func WithSlotMap(source []byte, entries []string) ([]byte, error) {
	doc, err := jsondoc.Parse(source)
	if err != nil {
		return nil, err
	}
	if err := withSlotMap(doc, entries); err != nil {
		return nil, err
	}
	return jsondoc.Marshal(doc), nil
}

func withSlotMap(doc jsondoc.Value, entries []string) error {
	seen := map[string]bool{}
	list := jsondoc.Array{}
	for i, e := range entries {
		if strings.ContainsAny(e, "\n\r") {
			return fmt.Errorf("slot map entry %d is not one line", i)
		}
		v, err := jsondoc.Parse([]byte(e))
		o, isObject := v.(*jsondoc.Object)
		if err != nil || !isObject {
			return fmt.Errorf("slot map entry %d is not an object with a node and its slots", i)
		}
		node, _ := o.Get("node")
		slots, hasSlots := o.Get("slots")
		name, _ := node.(string)
		if _, isList := slots.(jsondoc.Array); name == "" || !hasSlots || !isList {
			return fmt.Errorf("slot map entry %d is not an object with a node and its slots", i)
		}
		if seen[name] {
			return fmt.Errorf("slot map entry %d: the node is listed twice", i)
		}
		seen[name] = true
		list = append(list, o)
	}
	item, err := emptyList(doc, "slot_map")
	if err != nil {
		return err
	}
	item.Set("slot_map", list)
	return nil
}

// writeAtomic writes a file under a temporary name and renames it, so that a watcher never reads half a document.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
