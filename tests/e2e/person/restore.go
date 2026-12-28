package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The restore smoke (`just local-restore-smoke`, ADR 0089): the whole of a restore on the local installation. alice signs
// in, writes a KV secret, keeps its ETag and a refresh token; a hold is written in a second tenant and a key is revoked; the
// run is backed up and the archive's SHA-384 is taken from the audit fact backup.completed. Then the restore window DELETES
// what the durable and the temp store hold (`local.sh restore-window`, which refuses a project that is not this checkout's),
// `store restore plan` and `apply` bring it back, everything is started, and what a user and the operator see is checked: a
// second archive holds the items of the first, the secret reads, its ETag is another, the old refresh token is refused and a
// new sign-in works. IT DELETES THE DATA OF THE RUN.
//
// verifies: REQ-BACKUP-055, REQ-BACKUP-068
// It also shows the refresh token of REQ-BACKUP-008 refused, and not a browser session.

// totpStep is the time in which a one-time password cannot be used a second time.
const totpStep = 31 * time.Second

// changedAtStart are the backed-up kinds that an actor writes again when it starts after a restore, each with why. An item of
// such a kind may differ from the archive or be new; it may not be gone. It is empty: none does in this run.
var changedAtStart = map[string]string{}

var planDigestRE = regexp.MustCompile(`(?m)^plan digest ([0-9a-f]{96})$`)

func restoreSmoke() error {
	if remote {
		return errors.New("the restore smoke runs against the local installation only")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	// Before anything is written: the project is this checkout's own, since its data is deleted below.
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

	tmp, err := os.MkdirTemp("", "person-restore-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	logCopy := filepath.Join(tmp, "log")
	if err := os.MkdirAll(logCopy, 0o755); err != nil { //nolint:gosec // the indexer's uid must enter the copy
		return err
	}
	var from int64
	if err := cfg.copyLog(logCopy); err == nil {
		if from, err = logSize(logCopy); err != nil {
			return err
		}
	}

	fmt.Println("== 1. sluis login (alice), a KV secret and its ETag, a refresh token, a hold in a second tenant, a key revocation")
	if _, err := s.login(ctx); err != nil {
		return fmt.Errorf("sluis login: %w", err)
	}
	signedIn := time.Now()
	name, err := randomB64(9)
	if err != nil {
		return err
	}
	secret := &kvSecret{s: s, name: name, path: kvFolder + "/" + name}
	value := secret.value(1)
	if _, err := s.kv(ctx, value, "put", kvStore, secret.path, "--cas", "0"); err != nil {
		return err
	}
	before, err := secret.metadata(ctx)
	if err != nil {
		return err
	}
	refresh, tokenURL, err := s.heldRefreshToken(ctx)
	if err != nil {
		return fmt.Errorf("a refresh token to keep: %w", err)
	}
	if err := cfg.secondTenantItem(ctx); err != nil {
		return err
	}
	if err := cfg.revokeKey(ctx, tmp); err != nil {
		return err
	}

	fmt.Println("== 2. the backup, with two keys of the smoke's own")
	keyFile, err := writePlan(ctx, cfg, tmp, "")
	if err != nil {
		return err
	}
	planFile := filepath.Join(cfg.root, ".cache", "local", "backup-plan.json")
	defer func() {
		_ = os.Remove(planFile)
		if err := cfg.reseed(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "the run's own BackupPlan could not be put back:", err)
		}
	}()
	if err := cfg.reseed(ctx); err != nil {
		return err
	}
	first, archive, err := cfg.archiveItems(ctx, filepath.Join(tmp, "first"), keyFile)
	if err != nil {
		return err
	}
	for _, k := range comparedKinds {
		if countKind(first, k) == 0 {
			return fmt.Errorf("the archive holds no %s", k)
		}
	}
	sha, err := cfg.auditedDigest(ctx, logCopy, from, archive.path)
	if err != nil {
		return err
	}
	fmt.Printf("archive:       %s, %d items; SHA-384 from backup.completed\n", path.Base(archive.path), len(first))
	// The folder that `--from` names, and the key: readable by store@'s uid, which the restore runs as. The directory above
	// them on this host is this user's alone.
	source := filepath.Join(tmp, "from")
	// A PKCS#8 file of the P-384 key, or a pair file; `store restore` tells them apart by their content.
	identity := filepath.Join(tmp, "identity")
	if err := layOut(source, identity, filepath.Join(tmp, "first", "archive"), path.Base(archive.path), keyFile); err != nil {
		return err
	}

	fmt.Println("== 3. the restore window: the durable and temp stores are deleted")
	if out, err := cfg.local(ctx, "restore-window"); err != nil {
		return err
	} else if out != "" {
		fmt.Print(out)
	}
	if err := cfg.restoreSteps(ctx, source, identity, sha); err != nil {
		fmt.Fprintln(os.Stderr, "the restore window is left open; `just local-down` removes the run")
		return err
	}

	fmt.Println("== 5. the window is closed and everything starts")
	if _, err := cfg.local(ctx, "restore-end"); err != nil {
		return err
	}
	if err := cfg.requireHealthy(); err != nil {
		return err
	}

	fmt.Println("== 6. a second backup of the restored installation, compared with the first, item by item")
	second, _, err := cfg.archiveItems(ctx, filepath.Join(tmp, "second"), keyFile)
	if err != nil {
		return err
	}
	if err := compareArchives(first, second); err != nil {
		return err
	}

	fmt.Println("== 7. what a user sees: the secret, its ETag, the old refresh token, a new sign-in")
	// alice's one-time password of the first sign-in cannot be used again.
	time.Sleep(time.Until(signedIn.Add(totpStep)))
	again, err := newSession(cfg, "alice")
	if err != nil {
		return err
	}
	defer again.close()
	if _, err := again.login(ctx); err != nil {
		return fmt.Errorf("a new sign-in after the restore: %w", err)
	}
	fmt.Println("sign-in:       a new sign-in works")
	status, body, err := again.post(ctx, tokenURL, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {cliID}})
	if err != nil {
		return err
	}
	if status != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		return fmt.Errorf("the refresh token from before the restore answered %d, want 400 invalid_grant", status)
	}
	fmt.Println("refresh:       the token from before the restore is refused (invalid_grant)")
	if err := afterRestore(ctx, again, secret.path, value, before.Etag); err != nil {
		return err
	}

	fmt.Println("== 8. the operator's step: a new data key for the KV store")
	generation, err := cfg.rotateStoreKey(ctx)
	if err != nil {
		return err
	}
	if out, err := again.kv(ctx, "", "get", kvStore, secret.path); err != nil || out != value+"\n" {
		return errors.Join(errors.New("the secret does not read after the key was rotated"), err)
	}
	fmt.Printf("store %s:     generation %d, and the secret still reads\n", kvStore, generation)

	return auditTrail(cfg, logCopy, from, []string{"backup.completed", "restore.started", "restore.completed"}, "the restore smoke passed")
}

// restoreSteps are step 4: a wrong plan digest, the plan, the apply and the apply again.
func (c *config) restoreSteps(ctx context.Context, source, identity, sha string) error {
	fmt.Println("== 4. store restore: a wrong plan digest, plan, apply, and apply again")
	restore := func(args ...string) (string, error) {
		// The audit log is not read here: `plan` and `apply` take that choice from the operator.
		return c.local(ctx, append([]string{"restore", args[0], source, identity, sha, "--without-log"}, args[1:]...)...)
	}
	if _, err := restore("apply", "--plan-digest", strings.Repeat("0", 96)); refusedWith(err, "--plan-digest") != nil {
		return fmt.Errorf("apply with a wrong plan digest: %w", refusedWith(err, "--plan-digest"))
	}
	fmt.Println("wrong digest:  refused, exit 3")
	// A plan refuses a target that holds an item, so this one also shows that the refused apply wrote nothing.
	out, err := restore("plan")
	if err != nil {
		return fmt.Errorf("plan: %w", err)
	}
	found := planDigestRE.FindStringSubmatch(out)
	if found == nil || !strings.Contains(out, "\n  empty\n") {
		return errors.New("the plan names no digest, or does not say that the target is empty")
	}
	fmt.Print(out)
	out, err = restore("apply", "--plan-digest", found[1])
	if err != nil {
		return fmt.Errorf("apply: %w", err)
	}
	fmt.Print(out)
	if _, err := restore("apply", "--plan-digest", found[1]); refusedWith(err, "has finished") != nil {
		return fmt.Errorf("apply again: %w", refusedWith(err, "has finished"))
	}
	fmt.Println("apply again:   refused, exit 3: the restore of this plan has finished")
	return nil
}

// refusedWith is nil when err is a refusal (exit 3) that says words.
func refusedWith(err error, words string) error {
	var exit *exec.ExitError
	switch {
	case err == nil:
		return errors.New("it ended well, want a refusal")
	case errors.As(err, &exit) && exit.ExitCode() == 3 && strings.Contains(err.Error(), words):
		return nil
	}
	return fmt.Errorf("want exit 3 with %q: %w", words, err)
}

// local runs deploy/local/local.sh and returns what it printed on standard output. The error carries the end of its
// standard error, where a command of the restore says why it refused.
func (c *config) local(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, filepath.Join(c.root, "deploy", "local", "local.sh"), args...) //nolint:gosec // the script of this repository
	var stdout, stderr bytes.Buffer
	cmd.Dir, cmd.Stdout, cmd.Stderr = c.root, &stdout, &stderr
	if err := cmd.Run(); err != nil {
		lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
		if len(lines) > 8 {
			lines = lines[len(lines)-8:]
		}
		return stdout.String(), fmt.Errorf("local.sh %s: %w: %s", args[0], err, strings.Join(lines, "\n"))
	}
	return stdout.String(), nil
}

// heldRefreshToken signs in once more as a client of its own, uses the refresh token once, so that it is known to work, and
// returns its successor with the token endpoint.
func (s *session) heldRefreshToken(ctx context.Context) (token, endpoint string, err error) {
	a, err := s.newAuthRequest(ctx, nil)
	if err != nil {
		return "", "", err
	}
	tokens, err := s.signInAgain(ctx, a)
	if err != nil {
		return "", "", err
	}
	first, _ := tokens["refresh_token"].(string)
	status, b, err := s.post(ctx, a.token, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first}, "client_id": {cliID}})
	if err != nil {
		return "", "", err
	}
	var out struct {
		Refresh string `json:"refresh_token"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &out) != nil || out.Refresh == "" {
		return "", "", fmt.Errorf("the refresh answered %d", status)
	}
	return out.Refresh, a.token, nil
}

// archiveItems asks exporter@ for an archive and returns its items, address to the line of the item (version, value, expiry
// and index entries), with the archive left in dir.
func (c *config) archiveItems(ctx context.Context, dir, keyFile string) (map[string]string, archiveFile, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, archiveFile{}, err
	}
	if _, _, err := c.newArchive(ctx, dir, keyFile); err != nil {
		return nil, archiveFile{}, err
	}
	// The one that opened is the last that was written into dir; its name is found by its bytes.
	got, err := os.ReadFile(filepath.Join(dir, "archive")) //nolint:gosec // the file of this run
	if err != nil {
		return nil, archiveFile{}, err
	}
	all, err := c.objects(ctx)
	if err != nil {
		return nil, archiveFile{}, err
	}
	var file archiveFile
	for name, b := range all {
		if bytes.Equal(b, got) {
			file = archiveFile{path: name, size: len(b)}
		}
	}
	if file.path == "" {
		return nil, archiveFile{}, errors.New("the archive that was opened is not at the destination any more")
	}
	lines, err := c.openLines(ctx, keyFile, filepath.Join(dir, "archive"))
	return lines, file, err
}

// layOut makes the folder that `--from` names, <boundary>/<name>, and a copy of the key, both readable by any uid.
func layOut(source, identity, archive, name, keyFile string) error {
	dir := filepath.Join(source, boundary)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // store@'s uid reads it
		return err
	}
	for _, c := range [][2]string{{archive, filepath.Join(dir, name)}, {keyFile, identity}} {
		b, err := os.ReadFile(c[0])
		if err != nil {
			return err
		}
		if err := os.WriteFile(c[1], b, 0o644); err != nil { //nolint:gosec // as above; a test key of this run
			return err
		}
		// The umask of the caller does not count.
		if err := os.Chmod(c[1], 0o644); err != nil { //nolint:gosec // as above
			return err
		}
	}
	for _, d := range []string{source, dir} {
		if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // as above
			return err
		}
	}
	return nil
}

// auditedDigest is the SHA-384 that backup.completed gives for the archive at name (<seconds>-<id>.sluis-backup).
func (c *config) auditedDigest(ctx context.Context, logCopy string, from int64, name string) (string, error) {
	_, id, ok := strings.Cut(strings.TrimSuffix(path.Base(name), ".sluis-backup"), "-")
	if !ok {
		return "", errors.New("the archive's name has no id")
	}
	last := errors.New("there is no backup.completed of the archive")
	for deadline := time.Now().Add(batchWait); time.Now().Before(deadline) && ctx.Err() == nil; time.Sleep(time.Second) {
		if err := os.RemoveAll(logCopy); err != nil {
			return "", err
		}
		if err := os.MkdirAll(logCopy, 0o755); err != nil { //nolint:gosec // as above
			return "", err
		}
		if err := c.copyLog(logCopy); err != nil {
			return "", err
		}
		ev, err := c.events(logCopy, from)
		if err != nil {
			last = err
			continue
		}
		for _, r := range ev.Records {
			if r.Event == "backup.completed" && r.Archive == id && r.SHA384 != "" {
				return r.SHA384, nil
			}
		}
	}
	return "", last
}

// kindOf is the kind of an address: <boundary>/<tenant>/<kind>/<id>.
func kindOf(address string) string {
	p := strings.SplitN(address, "/", 4)
	if len(p) != 4 {
		return ""
	}
	return p[2]
}

func countKind(items map[string]string, kind string) int {
	n := 0
	for address := range items {
		if kindOf(address) == kind {
			n++
		}
	}
	return n
}

// compareArchives fails on an item of the first archive that is gone or differs, and on a new one, unless its kind is one
// that an actor writes again at start.
func compareArchives(first, second map[string]string) error {
	gone, differ, added, kinds := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	for address, line := range first {
		kind := kindOf(address)
		kinds[kind]++
		switch now, ok := second[address]; {
		case !ok:
			gone[kind]++
		case now != line:
			differ[kind]++
		}
	}
	for address := range second {
		if _, ok := first[address]; !ok {
			added[kindOf(address)]++
			kinds[kindOf(address)] += 0
		}
	}
	names := make([]string, 0, len(kinds))
	for k := range kinds {
		names = append(names, k)
	}
	slices.Sort(names)
	var bad []string
	for _, k := range names {
		why, known := changedAtStart[k]
		note := "same"
		if gone[k]+differ[k]+added[k] > 0 {
			note = strconv.Itoa(gone[k]) + " gone, " + strconv.Itoa(differ[k]) + " differ, " + strconv.Itoa(added[k]) + " new"
			if known && gone[k] == 0 {
				note += " (written again at start: " + why + ")"
			} else {
				bad = append(bad, k+": "+note)
			}
		}
		fmt.Printf("kind:          %-20s x%-3d %s\n", k, kinds[k], note)
	}
	if len(bad) > 0 {
		return fmt.Errorf("the restored installation does not hold what was backed up: %s", strings.Join(bad, "; "))
	}
	return nil
}

// afterRestore is the KV part of step 7: the value reads, its ETag is another, the old one is refused and the new one works.
func afterRestore(ctx context.Context, s *session, secretPath, value, oldEtag string) error {
	out, err := s.kv(ctx, "", "get", kvStore, secretPath)
	if err != nil {
		return err
	}
	if out != value+"\n" {
		return errors.New("sluis kv get did not print the value that was written before the restore")
	}
	k := &kvSecret{s: s, path: secretPath}
	now, err := k.metadata(ctx)
	if err != nil {
		return err
	}
	if now.Etag == "" || now.Etag == oldEtag {
		return errors.New("the ETag of the secret is the one from before the restore")
	}
	if err := s.kvExits(ctx, 3, "metadata", kvStore, secretPath, "--if-match", oldEtag, "--max-versions", "5"); err != nil {
		return fmt.Errorf("a change under the ETag from before the restore: %w", err)
	}
	if _, err := k.metadata(ctx, "--if-match", now.Etag, "--max-versions", "5"); err != nil {
		return fmt.Errorf("a change under the new ETag: %w", err)
	}
	fmt.Println("kv:            the secret reads, its ETag is another, the old If-Match is refused and the new one is taken")
	return nil
}
