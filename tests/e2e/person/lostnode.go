package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// The lost node smoke (`just local-lost-node-smoke`, ADR 0091, docs/operations/restore.md): the whole path of a restore
// onto a new node with a new key, with the real programs. alice writes the KV secrets A, B and C; the run is backed up;
// then B is deleted, C is written again and a key is revoked, and the audit log is copied. `local.sh lose-node` DELETES the
// containers and every volume of the project. What is kept is what is not on a node: the archive, the copy of the log, the
// log's public key, the config and secret sources (.cache/local) and the backup recovery key. A new node then makes a key
// of its own, `store restore prepare` runs on the "operator's machine" (this process's directory), and `plan` and `apply`
// run on the node. With the argument `stolen` the lost node is taken out of the KeyPlan and its wraps are left out.
//
// The run begins with P-384 keys (SLUIS_LOCAL_KEY_FORM=p384), so that its data keys have wraps of the older form, and moves
// to pairs (ADR 0101, `local.sh move-to-pairs`) before the archive: from then on the recovery key, the restore key, the key
// of the new node and the one-time key are pairs. After the archive, and before the node is lost, key@ deletes the wraps of
// the older form (`local.sh remove-older-wraps`, docs/operations/pairs.md, step 7); the archive still holds them. So the run
// also shows that what a user reads does not hang on them, that `prepare` does not take their deletion for an erasure, and
// what a restore from an archive older than the deletion brings back: the form `stolen` leaves every older wrap out, and
// the other form keeps the ones that the new node cannot compare.
//
// verifies: REQ-BACKUP-047, and REQ-BACKUP-087 with the argument `stolen`.
// IT DELETES THE WHOLE RUN AND BUILDS IT AGAIN.

var (
	wrappingIDRE  = regexp.MustCompile(`(?m)^wrapping key id: ([A-Za-z0-9_-]{43})\s*$`)
	wrappingPubRE = regexp.MustCompile(`(?m)^wrapping public key: ([A-Za-z0-9_-]+)\s*$`)
	sha384LineRE  = regexp.MustCompile(`\b([0-9a-f]{96})\b`)
	pairLabelRE   = regexp.MustCompile(`(?m)^pair label: ([a-z2-7]{52})\s*$`)
	pairPublicRE  = regexp.MustCompile(`(?m)^pair public key: ([A-Za-z0-9_-]+)\s*$`)
)

// rewrapWait is key@'s rewrap interval (60 s) with margin.
const rewrapWait = 100 * time.Second

// lostNode is what one run holds. operator and node are two directories of this process: what is in operator never goes to
// the node, and only what is in node is mounted into its containers.
type lostNode struct {
	cfg            *config
	s              *session
	operator, node string
	stolen         bool

	a, b, c          *kvSecret
	drill            string   // the key id that is revoked after the archive
	tokenKids        []string // the token keys of the lost node
	oldID, newID     string   // the thumbprints of the two wrapping keys
	olderRecovery    string   // the thumbprint of the P-384 recovery key that the run had before the move
	archive, sha     string   // the archive's file name and its SHA-384 from backup.completed
	preparedSHA      string
	oldLabels        []string // the recipients of the data key wraps of the archive
	prepared, identi string   // the files on the node

	oldPair, newPair string // the labels of the two nodes' pairs
	newPairPublic    string // the new node's public pair, as key check prints it
	restoreKey       string // the pair file of the restore role of the BackupPlan, after the move
}

func lostNodeSmoke(args []string) error {
	if remote {
		return errors.New("the lost node smoke runs against the local installation only")
	}
	stolen := len(args) == 1 && args[0] == "stolen"
	if len(args) > 1 || (len(args) == 1 && !stolen) {
		return errors.New("usage: person lost-node [stolen]")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	form, err := cfg.keyForm()
	if err != nil {
		return err
	}
	if form != formP384 {
		return errors.New("the lost node smoke begins with P-384 keys and moves them to pairs: run `just local-down`, then `SLUIS_LOCAL_KEY_FORM=p384 just local-up`")
	}
	// Before anything is written: the project is this checkout's own, since it is deleted below.
	if _, err := cfg.local(ctx, "owns"); err != nil {
		return err
	}
	if err := cfg.requireHealthy(); err != nil {
		return err
	}
	s, err := newSession(cfg, "alice")
	if err != nil {
		return err
	}
	defer s.close()
	tmp, err := os.MkdirTemp("", "person-lost-node-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	l := &lostNode{cfg: cfg, s: s, stolen: stolen, operator: filepath.Join(tmp, "operator"), node: filepath.Join(tmp, "node")}
	for _, d := range []string{l.operator, l.node} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return err
		}
	}
	planFile := filepath.Join(cfg.root, ".cache", "local", "backup-plan.json")
	defer func() {
		_ = os.Remove(planFile)
		if err := cfg.reseed(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "the run's own BackupPlan could not be put back:", err)
		}
	}()

	start := time.Now()
	for _, step := range []func(context.Context) error{l.before, l.lose, l.join, l.prepare, l.restore, l.check} {
		if err := step(ctx); err != nil {
			return err
		}
	}
	fmt.Printf("the lost node smoke passed (%s)\n", time.Since(start).Round(time.Second))
	return nil
}

func (l *lostNode) secret(name string) (*kvSecret, error) {
	suffix, err := randomB64(9)
	if err != nil {
		return nil, err
	}
	return &kvSecret{s: l.s, name: name + "-" + suffix, path: kvFolder + "/" + name + "-" + suffix}, nil
}

// before is the installation that will be lost: its values, its archive, what is withdrawn after it, and the copy of its
// log.
func (l *lostNode) before(ctx context.Context) error {
	cfg := l.cfg
	if err := l.listRecoveryKey(ctx); err != nil {
		return err
	}
	fmt.Println("== 2. sluis login (alice), and the KV secrets A, B and C")
	if _, err := l.s.login(ctx); err != nil {
		return fmt.Errorf("sluis login: %w", err)
	}
	for _, k := range []struct {
		at   **kvSecret
		name string
	}{{&l.a, "a"}, {&l.b, "b"}, {&l.c, "c"}} {
		var err error
		if *k.at, err = l.secret(k.name); err != nil {
			return err
		}
		if _, err := l.s.kv(ctx, (*k.at).value(1), "put", kvStore, (*k.at).path, "--cas", "0"); err != nil {
			return err
		}
	}
	// The public keys that the node signs tokens with, as a relying party sees them.
	var set jose.JSONWebKeySet
	if err := getJSON(ctx, l.s.hc, issuer+"/jwks", &set); err != nil {
		return fmt.Errorf("the published key set: %w", err)
	}
	for _, k := range set.Keys {
		l.tokenKids = append(l.tokenKids, k.KeyID)
	}
	if len(l.tokenKids) == 0 {
		return errors.New("the published key set is empty")
	}

	// Now that the data keys of A, B and C have wraps of the older form, the run moves to pairs.
	recovery, err := l.moveToPairs(ctx)
	if err != nil {
		return err
	}
	keyFile := l.restoreKey

	fmt.Println("== 3. an archive whose data keys all have a wrap for the recovery pair")
	logCopy := filepath.Join(l.operator, "watch")
	if err := os.MkdirAll(logCopy, 0o755); err != nil { //nolint:gosec // the indexer's uid must enter the copy
		return err
	}
	var from int64
	if err := cfg.copyLog(logCopy); err == nil {
		if from, err = logSize(logCopy); err != nil {
			return err
		}
	}
	// key@ rewraps once a minute, and only for the tenants it has used since it started.
	var (
		items   map[string]string
		archive archiveFile
	)
	for deadline := time.Now().Add(rewrapWait); ; time.Sleep(5 * time.Second) {
		if items, archive, err = l.archiveOf(ctx, keyFile); err != nil {
			return err
		}
		without := unwrappedFor(items, recovery)
		if len(without) == 0 {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("after %s these data keys have no wrap for the recovery key: %v", rewrapWait, without)
		}
	}
	l.oldLabels = wrapLabels(items)
	sha, err := cfg.auditedDigest(ctx, logCopy, from, archive.path)
	if err != nil {
		return err
	}
	l.archive, l.sha = path.Base(archive.path), sha
	// Off the node: this archive, in the folder that --from names. A later one does not leave the node in time.
	offNode := filepath.Join(l.operator, "from", boundary)
	if err := os.MkdirAll(offNode, 0o700); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(l.operator, "archive-of", "archive"))
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha512.Sum384(b)) != sha {
		return errors.New("the archive's SHA-384 is not the one of backup.completed")
	}
	if err := os.WriteFile(filepath.Join(offNode, l.archive), b, 0o600); err != nil { //nolint:gosec // the name is that of an archive of this run
		return err
	}
	fmt.Printf("archive:       %s; SHA-384 from backup.completed\n", l.archive)

	fmt.Println("== 4. after the archive: B is deleted, C is written again, a key is revoked")
	if _, err := l.s.kv(ctx, "", "delete", kvStore, l.b.path, "--versions", "1"); err != nil {
		return err
	}
	if _, err := l.s.kv(ctx, l.c.value(2), "put", kvStore, l.c.path, "--cas", "1"); err != nil {
		return err
	}
	if l.drill, err = randomB64(32); err != nil {
		return err
	}
	if _, err := cfg.revokeKids(ctx, l.operator, "drill", l.drill); err != nil {
		return err
	}

	if err := l.removeOlderWraps(ctx); err != nil {
		return err
	}

	fmt.Println("== 5. the copy of the audit log leaves the node")
	// The copy follows an archive (or its interval, 300 s at the least): a second archive is asked for, which stays behind.
	_, second, err := l.archiveOf(ctx, keyFile)
	if err != nil {
		return err
	}
	copied := filepath.Join(l.operator, "log")
	for deadline := time.Now().Add(backupWait); ; time.Sleep(2 * time.Second) {
		if err := os.RemoveAll(copied); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(copied, "main"), 0o755); err != nil { //nolint:gosec // as above
			return err
		}
		if err := cfg.copyVolume("state-log-copy", "/blob/audit/main", "driver-exporter-fs", filepath.Join(copied, "main")); err == nil {
			if ev, err := cfg.events(filepath.Join(copied, "main"), from); err == nil && completed(ev, second.sha384) {
				// The copy that prepare reads holds the facts of the deletion, so prepare is shown to step over them.
				if !slices.ContainsFunc(ev.Records, func(r eventOut) bool { return r.Event == "key.wrap.remove" }) {
					return errors.New("the copy of the audit log holds no key.wrap.remove")
				}
				break
			}
		}
		if time.Now().After(deadline) {
			return errors.New("the copy of the audit log never held the second backup.completed")
		}
	}
	vkey, err := cfg.verifierKey()
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(l.operator, "main.vkey"), []byte(vkey+"\n"), 0o600)
}

// listRecoveryKey is what an installation does long before it loses a node: the BackupPlan names a recovery key, and the
// KeyPlan lists its public key in `recovery_keys` and its thumbprint in `recipients`, so that key@ wraps every data key
// for it (ADR 0006, "The backup recovery key").
func (l *lostNode) listRecoveryKey(ctx context.Context) error {
	cfg := l.cfg
	fmt.Println("== 1. a BackupPlan with a recovery key of the smoke's own, listed in the KeyPlan")
	out, err := cfg.local(ctx, "key-check")
	if err != nil {
		return err
	}
	found := wrappingIDRE.FindStringSubmatch(out)
	if found == nil {
		return errors.New("key check names no wrapping key id")
	}
	l.oldID = found[1]
	if _, err = writePlan(ctx, cfg, l.operator, "300s"); err != nil {
		return err
	}
	public, err := publicOf(filepath.Join(l.operator, "recovery.pkcs8.der"))
	if err != nil {
		return err
	}
	id, _, err := recipientOf(public)
	if err != nil {
		return err
	}
	l.olderRecovery = id
	if _, err := cfg.local(ctx, "list-recovery-key", id, base64.RawURLEncoding.EncodeToString(public)); err != nil {
		return err
	}
	// key@ reads the new KeyPlan once store@ has reloaded it.
	for deadline := time.Now().Add(batchWait); ; time.Sleep(time.Second) {
		if err = l.recoveryListed(ctx, id); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return err
		}
	}
	// Until every tenant is rewrapped by another change: key@ rewraps only the tenants it has used since it started.
	return cfg.secondTenantItem(ctx)
}

// moveToPairs is the move of an installation to pairs (docs/operations/pairs.md): a restore pair and a recovery pair of the
// operator, `local.sh move-to-pairs`, and the wait until no data key lacks a pair wrap. It returns the label of the recovery
// pair.
func (l *lostNode) moveToPairs(ctx context.Context) (string, error) {
	cfg := l.cfg
	fmt.Println("== 2b. the installation moves to pairs: both plans at once, then the pair wraps")
	l.restoreKey = filepath.Join(l.operator, "restore.pair.json")
	restorePublic, _, err := cfg.restorePair(ctx, l.restoreKey)
	if err != nil {
		return "", err
	}
	recoveryPublic, label, err := cfg.restorePair(ctx, filepath.Join(l.operator, "recovery.pair.json"))
	if err != nil {
		return "", err
	}
	out, err := cfg.local(ctx, "move-to-pairs", "--restore", restorePublic, recoveryPublic)
	if err != nil {
		return "", err
	}
	fmt.Print(out)
	if err := l.recoveryListed(ctx, label); err != nil {
		return "", err
	}
	// The command fails while a data key lacks a wrap; a wrap of the older form alone is not enough either.
	lacks := []string{"data keys without a wrap for a listed recipient: 0\n", "data keys with only an older wrap for a listed recipient: 0\n"}
	for deadline := time.Now().Add(2 * rewrapWait); ; time.Sleep(5 * time.Second) {
		out, err = cfg.local(ctx, "key-check", "--wraps")
		if err == nil && strings.Contains(out, lacks[0]) && strings.Contains(out, lacks[1]) {
			break
		}
		if time.Now().After(deadline) {
			return "", errors.Join(fmt.Errorf("after %s data keys still lack a pair wrap:\n%s", 2*rewrapWait, out), err)
		}
	}
	found := pairLabelRE.FindStringSubmatch(out)
	if found == nil {
		return "", errors.New("key check names no pair label")
	}
	l.oldPair = found[1]
	fmt.Println("wraps:         key check finds no data key without a pair wrap")
	return label, nil
}

// removeOlderWraps is step 7 of docs/operations/pairs.md: key@ deletes the wraps of the older form, which are for recipients
// that the plan of pairs does not list. Then key@ starts again, so that it holds no data key from before, and alice signs in
// and reads what was there.
func (l *lostNode) removeOlderWraps(ctx context.Context) error {
	cfg := l.cfg
	fmt.Println("== 4b. key@ deletes the wraps of the older form, and starts again")
	out, err := cfg.local(ctx, "remove-older-wraps")
	if err != nil {
		return err
	}
	fmt.Print(out)
	if _, _, err := l.unlisted(ctx); err != nil {
		return err
	}
	id, _, _, err := cfg.container(ctx, "key")
	if err != nil {
		return err
	}
	if out, err := exec.CommandContext(ctx, "docker", "restart", id).CombinedOutput(); err != nil { //nolint:gosec // id is a container id that docker printed
		return fmt.Errorf("key@ did not start again: %s", strings.TrimSpace(string(out)))
	}
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Second) {
		if err = cfg.requireHealthy(); err == nil {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("after key@ started again: %w", err)
		}
	}
	again, err := newSession(cfg, "alice")
	if err != nil {
		return err
	}
	defer again.close()
	if _, err := again.login(ctx); err != nil {
		return fmt.Errorf("a sign-in after the older wraps were deleted: %w", err)
	}
	for _, w := range []struct {
		what string
		k    *kvSecret
		want int
	}{{"A", l.a, 1}, {"C", l.c, 2}} {
		out, err := again.kv(ctx, "", "get", kvStore, w.k.path)
		if err != nil {
			return err
		}
		if out != w.k.value(w.want)+"\n" {
			return fmt.Errorf("%s does not read its value after the older wraps were deleted", w.what)
		}
	}
	if err := again.kvExits(ctx, 1, "get", kvStore, l.b.path); err != nil {
		return fmt.Errorf("the deleted secret B: %w", err)
	}
	fmt.Println("wraps:         none is left for an unlisted recipient; a sign-in works, A and C read, B stays deleted")
	return nil
}

// unlisted is what `key check --wraps` counts: the data keys with a wrap for an unlisted recipient, and those of them that
// the node cannot compare. It requires that the switch is on, that no data key lacks a wrap, and that key@ has deleted what
// it can compare.
func (l *lostNode) unlisted(ctx context.Context) (keys, cannot int, err error) {
	out, err := l.cfg.local(ctx, "key-check", "--wraps")
	if err != nil {
		return 0, 0, err
	}
	if !strings.Contains(out, "unlisted wraps are removed: true\n") {
		return 0, 0, fmt.Errorf("key check does not say that unlisted wraps are removed:\n%s", out)
	}
	for _, f := range []struct {
		line string
		n    *int
	}{
		{"data keys with a wrap for an unlisted recipient: ", &keys},
		{"data keys with an unlisted wrap that this node cannot compare: ", &cannot},
	} {
		_, rest, found := strings.Cut(out, f.line)
		if _, err := fmt.Sscanf(rest, "%d", f.n); !found || err != nil {
			return 0, 0, fmt.Errorf("key check does not say %q", strings.TrimSpace(f.line))
		}
	}
	if keys != cannot {
		return keys, cannot, fmt.Errorf("%d data keys have a wrap for an unlisted recipient, and the node can compare all but %d of them", keys, cannot)
	}
	return keys, cannot, nil
}

// recoveryListed requires that `key check` counts one recovery recipient and names id.
func (l *lostNode) recoveryListed(ctx context.Context, id string) error {
	out, err := l.cfg.local(ctx, "key-check")
	if err != nil {
		return err
	}
	for _, want := range []string{"recovery recipients: 1\n", "recovery recipient id: " + id + "\n"} {
		if !strings.Contains(out, want) {
			return fmt.Errorf("key check does not say %q:\n%s", strings.TrimSpace(want), out)
		}
	}
	return nil
}

// publicOf is the SubjectPublicKeyInfo of the private key in a PKCS#8 file.
func publicOf(file string) ([]byte, error) {
	der, err := os.ReadFile(file) //nolint:gosec // the file of this run
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an EC key")
	}
	return x509.MarshalPKIXPublicKey(&key.PublicKey)
}

// recipientOf is the id of a public key in the KeyPlan (its RFC 7638 thumbprint) and the label that the ids of its wraps
// end with.
func recipientOf(spki []byte) (id, label string, err error) {
	public, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return "", "", err
	}
	sum, err := (&jose.JSONWebKey{Key: public}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(sum), strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum)), nil
}

// unwrappedFor are the data keys among the items of an archive that have no wrap for the recipient, by their address.
func unwrappedFor(items map[string]string, label string) []string {
	var keys, has []string
	for address := range items {
		if kindOf(address) == "data-key-wrap" {
			i := strings.LastIndexByte(address, '/')
			keys = append(keys, address[:i])
			if address[i+1:] == label {
				has = append(has, address[:i])
			}
		}
	}
	slices.Sort(keys)
	return slices.DeleteFunc(slices.Compact(keys), func(k string) bool { return slices.Contains(has, k) })
}

// archiveOf asks for an archive and returns its items; the file is <operator>/archive-of/archive.
func (l *lostNode) archiveOf(ctx context.Context, keyFile string) (map[string]string, archiveFile, error) {
	dir := filepath.Join(l.operator, "archive-of")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, archiveFile{}, err
	}
	return l.cfg.newArchive(ctx, dir, keyFile)
}

// wrapLabels are the recipients of the data key wraps among the items of an archive, sorted.
func wrapLabels(items map[string]string) []string {
	var out []string
	for address := range items {
		if kindOf(address) == "data-key-wrap" {
			out = append(out, address[strings.LastIndexByte(address, '/')+1:])
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// lose deletes the node: its containers and every volume, keys, stores, archives and log.
func (l *lostNode) lose(ctx context.Context) error {
	fmt.Println("== 6. the node is lost: every container and volume of it is deleted")
	_, err := l.cfg.local(ctx, "lose-node")
	return err
}

// join is steps 1 and 2 of the page: the new node starts key@ once with store@ stopped, and its key is listed.
func (l *lostNode) join(ctx context.Context) error {
	fmt.Println("== 7. a new node: key@ once with store@ stopped, then `key check`")
	out, err := l.cfg.local(ctx, "new-node")
	if err != nil {
		return err
	}
	ids, labels, pairs := wrappingIDRE.FindStringSubmatch(out), pairLabelRE.FindStringSubmatch(out), pairPublicRE.FindStringSubmatch(out)
	if ids == nil || wrappingPubRE.FindStringSubmatch(out) == nil || labels == nil || pairs == nil {
		return fmt.Errorf("the new node printed no wrapping key id, public key or pair:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		for _, want := range []string{"key ready", "wrapping", "pair label", "recipients listed", "store@", "Error", "error", "ended with status"} {
			if strings.Contains(line, want) {
				fmt.Println("node:         ", line)
				break
			}
		}
	}
	if strings.Contains(out, "key@ started once and ended with status 0") {
		return errors.New("key@ did not stop, although store@ is not running")
	}
	l.newID, l.newPair, l.newPairPublic = ids[1], labels[1], pairs[1]
	if l.newID == l.oldID || l.newPair == l.oldPair {
		return errors.New("the new node has the wrapping key or the pair of the lost one")
	}
	public, err := base64.RawURLEncoding.DecodeString(l.newPairPublic)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(l.operator, "node.pub"), public, 0o600); err != nil {
		return err
	}
	list := []string{"list-recipient", l.newPair, l.newPairPublic}
	if l.stolen {
		list = append(list, l.oldPair)
		fmt.Println("== 8. the KeyPlan lists the new node, and no longer the stolen one")
	} else {
		fmt.Println("== 8. the KeyPlan lists the new node beside the lost one")
	}
	_, err = l.cfg.local(ctx, list...)
	return err
}

// prepare is steps 3 and 4 of the page.
func (l *lostNode) prepare(ctx context.Context) error {
	fmt.Println("== 9. the node's one-time pair, and `store restore prepare` on the operator's machine")
	l.identi = filepath.Join(l.node, "transport.pair.json")
	public, _, err := l.cfg.restorePair(ctx, l.identi)
	if err != nil {
		return err
	}
	private, err := os.ReadFile(l.identi)
	if err != nil {
		return err
	}
	raw, err := base64.RawURLEncoding.DecodeString(public)
	if err != nil {
		return err
	}
	transport := filepath.Join(l.operator, "transport.pub")
	if err := os.WriteFile(transport, raw, 0o600); err != nil {
		return err
	}
	document := filepath.Join(l.operator, "prepared.json")
	cmd := exec.CommandContext(ctx, filepath.Join(l.cfg.root, "dist", "local", "bin", "actors", "store"), //nolint:gosec // the store binary of this build
		"restore", "prepare", "--boundary", boundary, "--from", filepath.Join(l.operator, "from"),
		"--identity", filepath.Join(l.operator, "recovery.pair.json"), "--expect-sha384", l.sha,
		"--log", filepath.Join(l.operator, "log", "main"), "--log-key", filepath.Join(l.operator, "main.vkey"),
		"--for-archive", transport, "--for-node", filepath.Join(l.operator, "node.pub"), "--for-node-thumbprint", l.newPair,
		"--out", document)
	out, err := cmd.CombinedOutput()
	fmt.Print(string(out))
	if err != nil {
		return fmt.Errorf("store restore prepare: %w", err)
	}
	for what, want := range map[string]string{"the deleted B": l.b.path, "the rewritten C": l.c.path, "the revoked key": l.drill} {
		if !strings.Contains(string(out), want) {
			return fmt.Errorf("prepare did not list %s (%s)", what, want)
		}
	}
	doc, err := os.ReadFile(document) //nolint:gosec // the file of this run
	if err != nil {
		return err
	}
	l.preparedSHA = fmt.Sprintf("%x", sha512.Sum384(doc))
	if !slices.Contains(sha384LineRE.FindAllString(string(out), -1), l.preparedSHA) {
		return errors.New("prepare did not print the SHA-384 of the document")
	}

	// To the node: the archive, the document and the private half of the one-time key. Its uid (store@'s) reads them.
	// The recovery key stays.
	from := filepath.Join(l.node, "from")
	if err := os.MkdirAll(filepath.Join(from, boundary), 0o755); err != nil { //nolint:gosec // store@'s uid reads it
		return err
	}
	l.prepared = filepath.Join(from, "prepared.json")
	archive, err := os.ReadFile(filepath.Join(l.operator, "from", boundary, l.archive))
	if err != nil {
		return err
	}
	for file, b := range map[string][]byte{filepath.Join(from, boundary, l.archive): archive, l.prepared: doc, l.identi: private} {
		if err := os.WriteFile(file, b, 0o644); err != nil { //nolint:gosec // as above; a test key of this run
			return err
		}
		if err := os.Chmod(file, 0o644); err != nil { //nolint:gosec // as above: the umask does not count
			return err
		}
	}
	for _, d := range []string{from, filepath.Join(from, boundary)} {
		if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // as above
			return err
		}
	}
	return nil
}

// restore is step 5: the restore window of the new node, plan, apply and the start.
func (l *lostNode) restore(ctx context.Context) error {
	fmt.Println("== 10. store restore plan and apply on the new node, then everything starts")
	if _, err := l.cfg.local(ctx, "restore-window"); err != nil {
		return err
	}
	flags := []string{"--prepared", "/restore/from/prepared.json", "--expect-prepared-sha384", l.preparedSHA}
	if l.stolen {
		// The lost node has wraps under both labels: of its pair, and of the older form of its wrapping key. The archive is from
		// before the older wraps were deleted, and the new node has none of its own to compare them with, so the older recovery
		// key is named too: what is not restored need not be deleted.
		flags = append(flags, "--without-recipient", l.oldPair, "--without-recipient", l.oldID, "--without-recipient", l.olderRecovery)
	}
	restore := func(phase string, more ...string) (string, error) {
		a := []string{"restore", phase, filepath.Join(l.node, "from"), l.identi, l.sha}
		return l.cfg.local(ctx, append(append(a, flags...), more...)...)
	}
	out, err := restore("plan")
	if err != nil {
		return fmt.Errorf("plan: %w", err)
	}
	fmt.Print(out)
	found := planDigestRE.FindStringSubmatch(out)
	if found == nil {
		return errors.New("the plan names no digest")
	}
	if out, err = restore("apply", "--plan-digest", found[1]); err != nil {
		return fmt.Errorf("apply: %w", err)
	}
	fmt.Print(out)
	if _, err := l.cfg.local(ctx, "restore-end"); err != nil {
		return err
	}
	if _, err := l.cfg.local(ctx, "vkey"); err != nil {
		return err
	}
	return l.cfg.requireHealthy()
}

// check is what a user and the operator see on the new node.
func (l *lostNode) check(ctx context.Context) error {
	cfg := l.cfg
	fmt.Println("== 11. the token keys of the lost node are revoked, and alice signs in")
	again, err := newSession(cfg, "alice")
	if err != nil {
		return err
	}
	defer again.close()
	_, before := again.login(ctx)
	if before == nil {
		fmt.Println("before revoke: a sign-in works")
	} else {
		fmt.Println("before revoke: a sign-in is refused:", before)
	}
	keys, err := cfg.revokeKids(ctx, l.operator, "lost-board", l.tokenKids...)
	if err != nil {
		return err
	}
	for _, k := range keys {
		fmt.Printf("revoke:        token key %s of the lost node, already revoked: %t\n", k.Kid, k.Already)
	}
	if before != nil {
		for deadline := time.Now().Add(2 * time.Minute); ; {
			time.Sleep(totpStep)
			if _, err = again.login(ctx); err == nil {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("a sign-in after the token keys were revoked: %w", err)
			}
		}
		fmt.Println("after revoke:  a sign-in works")
	}

	fmt.Println("== 12. the KV secrets, the revoked key, the audit log and the node's folders")
	for _, w := range []struct {
		what string
		k    *kvSecret
	}{{"A", l.a}, {"C", l.c}} {
		out, err := again.kv(ctx, "", "get", kvStore, w.k.path)
		if err != nil {
			return err
		}
		if out != w.k.value(1)+"\n" {
			return fmt.Errorf("%s does not read the value that the archive has", w.what)
		}
	}
	fmt.Println("kv:            A reads its value, C reads the OLD value (version 1)")
	if err := again.kvExits(ctx, 1, "get", kvStore, l.b.path); err != nil {
		return fmt.Errorf("the secret B, which was deleted after the archive: %w", err)
	}
	fmt.Println("kv:            B is gone")
	revoked, err := cfg.revokeKids(ctx, l.operator, "drill", l.drill)
	if err != nil {
		return err
	}
	if !revoked[0].Already {
		return errors.New("the key that was revoked after the archive is not revoked on the new node")
	}
	fmt.Println("revocation:    the key revoked after the archive is already revoked")

	if err := l.auditHolds(ctx); err != nil {
		return err
	}
	if err := l.recoveryKeyNotOnNode(ctx); err != nil {
		return err
	}

	fmt.Println("== 13. a new data key for the KV store, and the wraps of a new archive")
	generation, err := cfg.rotateStoreKey(ctx)
	if err != nil {
		return err
	}
	if out, err := again.kv(ctx, "", "get", kvStore, l.a.path); err != nil || out != l.a.value(1)+"\n" {
		return errors.Join(errors.New("the secret A does not read after the key was rotated"), err)
	}
	fmt.Printf("store %s:     generation %d, and A still reads\n", kvStore, generation)
	items, _, err := l.archiveOf(ctx, l.restoreKey)
	if err != nil {
		return err
	}
	now := wrapLabels(items)
	gone := slices.DeleteFunc(slices.Clone(l.oldLabels), func(s string) bool { return slices.Contains(now, s) })
	added := slices.DeleteFunc(slices.Clone(now), func(s string) bool { return slices.Contains(l.oldLabels, s) })
	wantGone := 0
	if l.stolen {
		wantGone = 3 // the labels of the stolen node's pair, of the older form of its key and of the older recovery key
	}
	if len(added) != 1 || added[0] != l.newPair || len(gone) != wantGone {
		return fmt.Errorf("the data keys are wrapped for %d new recipients and %d of the old are gone, want 1 and %d", len(added), len(gone), wantGone)
	}
	fmt.Printf("wraps:         one new recipient (the new node), %d of the old ones gone\n", len(gone))
	return l.unlistedAfterRestore(ctx)
}

// unlistedAfterRestore looks at the wraps that the archive brought back. The run's KeyPlan still has the switch. A new node
// has no wrap of the older form, so it cannot compare the older ones and removes none of them: none is left only where the
// restore left them all out. Either way alice signs in and reads A.
func (l *lostNode) unlistedAfterRestore(ctx context.Context) error {
	var keys int
	for deadline := time.Now().Add(rewrapWait); ; time.Sleep(5 * time.Second) {
		var err error
		if keys, _, err = l.unlisted(ctx); err == nil {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return err
		}
	}
	if l.stolen != (keys == 0) {
		return fmt.Errorf("%d data keys have a wrap for an unlisted recipient after the restore (stolen: %t)", keys, l.stolen)
	}
	time.Sleep(totpStep)
	last, err := newSession(l.cfg, "alice")
	if err != nil {
		return err
	}
	defer last.close()
	if _, err := last.login(ctx); err != nil {
		return fmt.Errorf("the last sign-in: %w", err)
	}
	if out, err := last.kv(ctx, "", "get", kvStore, l.a.path); err != nil || out != l.a.value(1)+"\n" {
		return errors.Join(errors.New("the secret A does not read at the end"), err)
	}
	if err := last.kvExits(ctx, 1, "get", kvStore, l.b.path); err != nil {
		return fmt.Errorf("the secret B at the end: %w", err)
	}
	fmt.Printf("wraps:         %d data keys keep an older wrap from the archive, which the new node cannot compare; a sign-in works, A reads, B is gone\n", keys)
	return nil
}

// auditHolds finds restore.started and restore.completed, with the digest of the prepared document, in the new node's log.
func (l *lostNode) auditHolds(ctx context.Context) error {
	logCopy := filepath.Join(l.operator, "new-log")
	for deadline := time.Now().Add(batchWait); ; time.Sleep(time.Second) {
		if err := os.RemoveAll(logCopy); err != nil {
			return err
		}
		if err := os.MkdirAll(logCopy, 0o755); err != nil { //nolint:gosec // the indexer's uid must enter the copy
			return err
		}
		var found []string
		err := l.cfg.copyLog(logCopy)
		if err == nil {
			var ev *eventsOut
			if ev, err = l.cfg.events(logCopy, 0); err == nil {
				for _, r := range ev.Records {
					if (r.Event == "restore.started" || r.Event == "restore.completed") && r.Prepared == l.preparedSHA {
						found = append(found, r.Event)
					}
				}
			}
		}
		if slices.Contains(found, "restore.started") && slices.Contains(found, "restore.completed") {
			vkey, err := l.cfg.verifierKey()
			if err != nil {
				return err
			}
			res, err := l.cfg.verify(vkey, logCopy)
			if err != nil {
				return fmt.Errorf("sluis audit verify: %w", err)
			}
			fmt.Println("audit:         restore.started and restore.completed name the prepared document's SHA-384")
			fmt.Println("audit verify: ", res)
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return errors.Join(fmt.Errorf("the log of the new node holds %v with the prepared digest", found), err)
		}
	}
}

// recoveryKeyNotOnNode searches every volume of the new node, and the directory of the run that its containers are fed
// from, for both private halves of the recovery pair (the seed of the ML-KEM key and the P-384 key) and for the private
// half of the P-384 recovery key that the run had before the move. The public pair, which the BackupPlan of the node holds,
// is the control that the search reads the files.
func (l *lostNode) recoveryKeyNotOnNode(ctx context.Context) error {
	der, err := os.ReadFile(filepath.Join(l.operator, "recovery.pkcs8.der"))
	if err != nil {
		return err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return errors.New("the recovery key is not an EC key")
	}
	scalar, err := key.Bytes()
	if err != nil {
		return err
	}
	pairFile, err := os.ReadFile(filepath.Join(l.operator, "recovery.pair.json"))
	if err != nil {
		return err
	}
	var pair struct {
		Seed      []byte `json:"mlkem1024_seed"`
		P384      []byte `json:"p384_private"`
		MLKEMKey  []byte `json:"mlkem1024"`
		P384Point []byte `json:"p384"`
	}
	if err := json.Unmarshal(pairFile, &pair); err != nil || len(pair.Seed) != 64 || len(pair.P384) != 48 {
		return errors.New("the recovery pair file does not hold both private halves")
	}
	secret := [][]byte{der, pairFile}
	for _, private := range [][]byte{scalar, pair.Seed, pair.P384} {
		secret = append(secret, private, []byte(hex.EncodeToString(private)))
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		for _, private := range [][]byte{der, scalar, pair.Seed, pair.P384} {
			secret = append(secret, []byte(strings.TrimRight(enc.EncodeToString(private), "=")))
		}
	}
	control := []byte(base64.StdEncoding.EncodeToString(slices.Concat(pair.MLKEMKey, pair.P384Point)))
	files, seen := 0, false
	search := func(name string, b []byte) error {
		files++
		seen = seen || bytes.Contains(b, control)
		for _, s := range secret {
			if bytes.Contains(b, s) {
				return fmt.Errorf("the private half of the recovery key is on the node, in %s", name)
			}
		}
		return nil
	}

	compose, err := os.ReadFile(filepath.Join(l.cfg.root, "deploy", "local", "compose.yaml"))
	if err != nil {
		return err
	}
	alpine := regexp.MustCompile(`alpine@sha256:[0-9a-f]{64}`).FindString(string(compose))
	listed, err := exec.CommandContext(ctx, "docker", "volume", "ls", "--quiet", "--filter", "label=com.docker.compose.project="+l.cfg.project).Output() //nolint:gosec // G204: the project name is the recipe's own
	if err != nil {
		return err
	}
	volumes := strings.Fields(string(listed))
	a := []string{"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--cap-add", "DAC_READ_SEARCH", "--user", "0:0"}
	for _, v := range volumes {
		a = append(a, "-v", v+":/v/"+v+":ro")
	}
	var stdout bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", append(a, alpine, "tar", "-C", "/v", "-cf", "-", ".")...) //nolint:gosec // the image is pinned in the Compose file
	cmd.Stdout = &stdout
	// tar says that it leaves the sockets out, and may exit 1 for a temporary file that went away.
	runErr := cmd.Run()
	tr := tar.NewReader(&stdout)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errors.Join(fmt.Errorf("read the volumes of the node: %w", err), runErr)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<27))
		if err != nil {
			return err
		}
		if err := search(h.Name, b); err != nil {
			return err
		}
	}
	err = filepath.WalkDir(filepath.Join(l.cfg.root, ".cache", "local"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // the state of this run
		if errors.Is(err, fs.ErrPermission) {
			return nil
		}
		if err != nil {
			return err
		}
		return search(p, b)
	})
	if err != nil {
		return err
	}
	if !seen {
		return errors.New("the search of the node did not find the recovery key's public half either: it does not read the files")
	}
	fmt.Printf("recovery key:  its private half is in none of %d files of %d volumes and of the run's directory\n", files, len(volumes))
	return nil
}
