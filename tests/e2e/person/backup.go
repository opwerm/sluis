package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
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

	"connectrpc.com/connect"

	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	"sluis.id/kits/go/rpc"
)

// The backup smoke (`just local-backup-smoke`): alice signs in and writes a KV secret, a person hold is written in a
// second tenant, and root revokes a key that no component holds (backupseed.go). The run's BackupPlan is replaced by one with two keys that the smoke makes itself, exporter@ is asked
// for an archive with SIGUSR1, and the archive is taken out of the destination's volume and opened with the test key. Its
// items are compared with what store@ holds, read with exporter@'s own uid, and `backup.completed` is found in the audit log.

// comparedKinds are the kinds of the archive that nothing writes after the smoke's own writes, so that store@ must hold
// exactly what the archive holds.
var comparedKinds = []string{"kv-secret", "kv-version", "data-key-wrap", "key-revocation", "person", "person-hold"}

const backupWait = 90 * time.Second

func backupSmoke() error {
	if remote {
		return errors.New("the backup smoke runs against the local installation only")
	}
	cfg, err := loadConfig()
	if err != nil {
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
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	tmp, err := os.MkdirTemp("", "person-backup-")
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

	fmt.Println("== 1. sluis login (alice), a KV secret, a hold in a second tenant and a key revocation")
	if _, err := s.login(ctx); err != nil {
		return fmt.Errorf("sluis login: %w", err)
	}
	name, err := randomB64(9)
	if err != nil {
		return err
	}
	if _, err := s.kv(ctx, `{"note":"made by the backup smoke"}`, "put", kvStore, "smoke/"+name, "--cas", "0"); err != nil {
		return err
	}
	if err := cfg.secondTenantItem(ctx); err != nil {
		return err
	}
	if err := cfg.revokeKey(ctx, tmp); err != nil {
		return err
	}

	fmt.Println("== 2. a BackupPlan with two keys of the smoke's own")
	// The plan asks for the copy of the audit log too; its interval is the shortest there is, so within this run a copy
	// after the first one can only be the one that follows an archive.
	keyFile, err := writePlan(ctx, cfg, tmp, "300s")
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

	fmt.Println("== 3. SIGUSR1 to exporter@, and the archive it makes")
	items, archive, err := cfg.newArchive(ctx, tmp, keyFile)
	if err != nil {
		return err
	}
	tenants := map[string]bool{}
	kinds := map[string]int{}
	wanted := map[string]string{}
	var lists []string
	for address, value := range items {
		p := strings.SplitN(address, "/", 4)
		if len(p) != 4 {
			return fmt.Errorf("the archive holds an address of %d parts", len(p))
		}
		tenant, kind := p[1], p[2]
		kinds[kind]++
		if tenant != "-" {
			tenants[tenant] = true
		}
		if slices.Contains(comparedKinds, kind) {
			wanted[address] = value
			if l := kind + ":" + tenant; !slices.Contains(lists, l) {
				lists = append(lists, l)
			}
		}
	}
	fmt.Printf("archive:       %s, %d bytes, %d items of %d kinds, %d tenants\n",
		path.Base(archive.path), archive.size, len(items), len(kinds), len(tenants))
	counts := []string{}
	for k, n := range kinds {
		counts = append(counts, fmt.Sprintf("%s x%d", k, n))
	}
	slices.Sort(counts)
	fmt.Println("kinds:        ", strings.Join(counts, ", "))
	for _, k := range comparedKinds {
		if kinds[k] == 0 {
			return fmt.Errorf("the archive holds no %s", k)
		}
	}
	if len(tenants) < 2 {
		return fmt.Errorf("the archive holds the items of %d tenants, want at least 2", len(tenants))
	}

	fmt.Println("== 4. the archive's items against what store@ holds, read as exporter@")
	slices.Sort(lists)
	stored, err := cfg.storedItems(ctx, lists)
	if err != nil {
		return err
	}
	if len(stored) != len(wanted) {
		return fmt.Errorf("store@ holds %d items of the compared kinds and the archive %d", len(stored), len(wanted))
	}
	for address, value := range stored {
		if wanted[address] != value {
			return fmt.Errorf("an item of %s differs or is missing in the archive", strings.SplitN(address, "/", 4)[2])
		}
	}
	for _, k := range comparedKinds {
		fmt.Printf("same:          %-16s x%d\n", k, kinds[k])
	}

	fmt.Println("== 5. the copy of the audit log, judged alone, and its read-only source")
	if err := cfg.copiedLog(ctx, tmp, from, archive.sha384); err != nil {
		return fmt.Errorf("the copy of the audit log: %w", err)
	}
	if err := cfg.sourceRefusesAWrite(ctx); err != nil {
		return err
	}
	return auditTrail(cfg, logCopy, from, []string{"backup.completed"}, "the backup smoke passed")
}

// writePlan writes the run's own BackupPlan with two new keys of the run's form, and their private keys into dir
// (<role>.pair.json, or <role>.pkcs8.der). It returns the file of the key of the restore role. A non-empty copyEvery asks
// for the copy of the audit log at that interval.
func writePlan(ctx context.Context, cfg *config, dir, copyEvery string) (keyFile string, err error) {
	form, err := cfg.keyForm()
	if err != nil {
		return "", err
	}
	var list []map[string]string
	for _, role := range []string{"restore", "recovery"} {
		var file string
		var pub []byte
		if form == formPair {
			file = filepath.Join(dir, role+".pair.json")
			public, _, err := cfg.restorePair(ctx, file)
			if err != nil {
				return "", err
			}
			if pub, err = base64.RawURLEncoding.DecodeString(public); err != nil {
				return "", err
			}
		} else {
			file = filepath.Join(dir, role+".pkcs8.der")
			if pub, err = p384Key(file); err != nil {
				return "", err
			}
		}
		if role == "restore" {
			keyFile = file
		}
		list = append(list, map[string]string{"role": role, "public_key": base64.StdEncoding.EncodeToString(pub)})
	}
	doc := map[string]any{"interval": "86400s", "retention": "2592000s", "recipients": list}
	if copyEvery != "" {
		doc["audit_log_copy_interval"] = copyEvery
	}
	plan, err := json.Marshal(map[string]any{"default": doc})
	if err != nil {
		return "", err
	}
	return keyFile, os.WriteFile(filepath.Join(cfg.root, ".cache", "local", "backup-plan.json"), plan, 0o600)
}

// p384Key makes a P-384 key, writes its private half to file (PKCS#8) and returns its public half (SubjectPublicKeyInfo).
func p384Key(file string) ([]byte, error) {
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(file, der, 0o600); err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(k.PublicKey())
}

func (c *config) reseed(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, filepath.Join(c.root, "deploy", "local", "local.sh"), "reseed") //nolint:gosec // the script of this repository
	cmd.Dir = c.root
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("local.sh reseed: %w: %s", err, firstLine(string(out)))
	}
	return nil
}

// The forms of the keys of a run (SLUIS_LOCAL_KEY_FORM; ADR 0101).
const (
	formPair = "pair"
	formP384 = "p384"
)

// keyForm is the form of the keys of the run, which local.sh keeps in its state. A run with no record is of P-384 keys.
func (c *config) keyForm() (string, error) {
	b, err := os.ReadFile(filepath.Join(c.root, ".cache", "local", "key-form"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return formP384, nil
	case err != nil:
		return "", err
	}
	form := strings.TrimSpace(string(b))
	if form != formPair && form != formP384 {
		return "", fmt.Errorf("the run's key form is %q", form)
	}
	return form, nil
}

// restorePair runs `store restore pair`: a pair whose private halves are written to file, and whose public pair, as it
// prints it (base64url without padding), and label are returned.
func (c *config) restorePair(ctx context.Context, file string) (public, label string, err error) {
	out, err := exec.CommandContext(ctx, filepath.Join(c.root, "dist", "local", "bin", "actors", "store"), //nolint:gosec // the store binary of this build
		"restore", "pair", "--out", file, "--output", "json").Output()
	if err != nil {
		return "", "", fmt.Errorf("store restore pair: %w", err)
	}
	var made struct {
		Public string `json:"pair_public_key"`
		Label  string `json:"pair_label"`
	}
	if err := json.Unmarshal(out, &made); err != nil || made.Public == "" || made.Label == "" {
		return "", "", errors.New("store restore pair printed no pair")
	}
	return made.Public, made.Label, nil
}

// container is the id, the uid and the groups of a service's container.
func (c *config) container(ctx context.Context, service string) (id, user string, groups []string, err error) {
	out, err := exec.CommandContext(ctx, "docker", "ps", "-q", "--filter", "label=com.docker.compose.project="+c.project, //nolint:gosec // G204: the project name is the recipe's own
		"--filter", "label=com.docker.compose.service="+service).Output()
	id = strings.TrimSpace(string(out))
	if err != nil || id == "" {
		return "", "", nil, fmt.Errorf("the %s container is not running", service)
	}
	out, err = exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.Config.User}} {{range .HostConfig.GroupAdd}}{{.}} {{end}}", id).Output() //nolint:gosec // id is a container id that docker printed
	f := strings.Fields(string(out))
	if err != nil || len(f) == 0 {
		return "", "", nil, fmt.Errorf("the %s container cannot be inspected", service)
	}
	return id, f[0], f[1:], nil
}

type archiveFile struct {
	path   string
	size   int
	sha384 string // in lower-case hexadecimal, as backup.completed names it
}

// objects are the archives of the destination, read out of its volume as the driver's uid.
func (c *config) objects(ctx context.Context) (map[string][]byte, error) {
	compose, err := os.ReadFile(filepath.Join(c.root, "deploy", "local", "compose.yaml"))
	if err != nil {
		return nil, err
	}
	alpine := regexp.MustCompile(`alpine@sha256:[0-9a-f]{64}`).FindString(string(compose))
	if alpine == "" {
		return nil, errors.New("deploy/local/compose.yaml names no alpine image")
	}
	u, err := uidOf("driver-exporter-fs")
	if err != nil {
		return nil, err
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--user", u+":"+u, //nolint:gosec // the image is pinned in the Compose file of this repository
		"-v", c.project+"_state-backup:/backup:ro", alpine, "tar", "-C", "/backup", "-cf", "-", ".")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil && !vanishedTemporaries(stderr.String()) {
		return nil, fmt.Errorf("read the destination: %s", firstLine(stderr.String()))
	}
	out := map[string][]byte{}
	tr := tar.NewReader(&stdout)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read the destination: %w", err)
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".sluis-backup") {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<25))
		if err != nil {
			return nil, err
		}
		out[path.Clean(h.Name)] = b
	}
}

// newArchive asks for archives until one appears that the smoke's key opens (store@ may still hold the earlier plan), and
// gives its items, address to base64 value.
func (c *config) newArchive(ctx context.Context, dir, keyFile string) (map[string]string, archiveFile, error) {
	before, err := c.objects(ctx)
	if err != nil {
		return nil, archiveFile{}, err
	}
	id, _, _, err := c.container(ctx, "exporter")
	if err != nil {
		return nil, archiveFile{}, err
	}
	last := errors.New("no new archive")
	tried := map[string]bool{}
	for deadline := time.Now().Add(backupWait); time.Now().Before(deadline); {
		if out, err := exec.CommandContext(ctx, "docker", "kill", "--signal", "USR1", id).CombinedOutput(); err != nil { //nolint:gosec // as above
			return nil, archiveFile{}, fmt.Errorf("docker kill --signal USR1: %s", firstLine(string(out)))
		}
		time.Sleep(3 * time.Second)
		now, err := c.objects(ctx)
		if err != nil {
			return nil, archiveFile{}, err
		}
		for name, b := range now {
			if _, old := before[name]; old || tried[name] {
				continue
			}
			tried[name] = true
			file := filepath.Join(dir, "archive")
			if err := os.WriteFile(file, b, 0o600); err != nil {
				return nil, archiveFile{}, err
			}
			items, err := c.open(ctx, keyFile, file)
			if err != nil {
				last = err
				continue
			}
			return items, archiveFile{path: name, size: len(b), sha384: fmt.Sprintf("%x", sha512.Sum384(b))}, nil
		}
	}
	return nil, archiveFile{}, fmt.Errorf("within %s: %w", backupWait, last)
}

// open opens the archive with the test key: address to base64 value.
func (c *config) open(ctx context.Context, keyFile, archive string) (map[string]string, error) {
	lines, err := c.openLines(ctx, keyFile, archive)
	if err != nil {
		return nil, err
	}
	items := map[string]string{}
	for address, line := range lines {
		var it struct{ Value string }
		if err := json.Unmarshal([]byte(line), &it); err != nil {
			return nil, err
		}
		items[address] = it.Value
	}
	return items, nil
}

// openLines opens the archive with the test key, with the example of the archive's crate: address to the item's line
// (version, value, expiry and index entries).
func (c *config) openLines(ctx context.Context, keyFile, archive string) (map[string]string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "cargo", "run", "--quiet", "--package", "sluis-backup", "--example", "open-with-test-key", "--", keyFile, archive) //nolint:gosec // the arguments are the smoke's own files
	cmd.Dir, cmd.Stdout, cmd.Stderr = c.root, &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("the archive does not open: %s", firstLine(stderr.String()))
	}
	items := map[string]string{}
	lines := bufio.NewScanner(&stdout)
	lines.Buffer(nil, 1<<24)
	for lines.Scan() {
		var it struct{ Address string }
		if err := json.Unmarshal(lines.Bytes(), &it); err != nil {
			return nil, err
		}
		items[it.Address] = lines.Text()
	}
	return items, lines.Err()
}

// storedItems runs the step `backup-items` in a container that is exporter@ to store@.
func (c *config) storedItems(ctx context.Context, lists []string) (map[string]string, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	_, user, groups, err := c.container(ctx, "exporter")
	if err != nil {
		return nil, err
	}
	a := []string{"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", user}
	for _, g := range groups {
		a = append(a, "--group-add", g)
	}
	a = append(a, "-v", c.project+"_run-store:/run/sluis/store:ro", "-v", self+":/person:ro", "--entrypoint", "/person", c.image(),
		"step", "backup-items", "--lists", strings.Join(lists, ","))
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", a...) //nolint:gosec // G204: the arguments are built here from the container and the registry
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("step backup-items: %s", firstLine(stderr.String()))
	}
	out := map[string]string{}
	return out, json.Unmarshal(stdout.Bytes(), &out)
}

// stepBackupItems lists each `kind:tenant` of lists (tenant `-` for none) and prints address to base64 value.
func stepBackupItems(args []string) error {
	fs := flag.NewFlagSet("backup-items", flag.ContinueOnError)
	lists := fs.String("lists", "", "kind:tenant, separated by commas")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	hc, url := rpc.Dial("/run/sluis/store/" + boundary + ".sock")
	st := storev2alpha1connect.NewStoreServiceClient(hc, url, rpc.ClientOptions()...)
	out := map[string]string{}
	for l := range strings.SplitSeq(*lists, ",") {
		kind, tenant, _ := strings.Cut(l, ":")
		asked := tenant
		if asked == "-" {
			asked = ""
		}
		for token := ""; ; {
			res, err := st.List(ctx, connect.NewRequest(&storev2alpha1.ListRequest{Kind: kind, Tenant: asked, PageSize: 16, PageToken: token}))
			if err != nil {
				return describe("store List "+kind, err)
			}
			for _, it := range res.Msg.GetItems() {
				out[strings.Join([]string{boundary, tenant, kind, it.GetAddress().GetId()}, "/")] = base64.StdEncoding.EncodeToString(it.GetValue())
			}
			if token = res.Msg.GetNextPageToken(); token == "" {
				break
			}
		}
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
