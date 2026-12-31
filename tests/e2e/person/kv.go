package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The KV smoke (`just local-kv-smoke`): alice signs in and runs each command of the real `sluis kv` on a secret of the store
// `dev`, through the forwarder, entry and kv: put, get, list, metadata and a change of its settings, delete and undelete.
// Then root starts a new generation of the store's key with `sluis key rotate`, alice rewraps the store and reads the values
// back, and the secret is destroyed, a version first. The records of the run are found in the audit log and `sluis audit
// verify` checks the log.

// kvWanted are the records of the run that must be in the log.
var kvWanted = []string{
	"entry.kv", "exchange.token", "kv.write", "kv.read", "kv.list", "kv.metadata.read", "kv.metadata.write", "kv.delete",
	"kv.undelete", "kv.rewrap", "kv.destroy", "key.store_key.rotate",
}

const (
	kvStore    = "dev" // tests/installations/local/config/kv-store.json
	kvBoundary = "dev"
	kvFolder   = "smoke"
	// kvNewKeyWait is how long a key@ may still seal under the older generation (docs/reference/cli.md, `sluis key rotate`),
	// with margin.
	kvNewKeyWait = 75 * time.Second
)

func kvSmoke() error {
	if remote {
		return errors.New("the KV smoke runs against the local installation only")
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	logCopy, err := os.MkdirTemp("", "person-kv-log-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(logCopy) }()
	if err := os.Chmod(logCopy, 0o755); err != nil { //nolint:gosec // the indexer's uid must enter the copy
		return err
	}
	// The records of this run are the entries after the log's size now.
	var from int64
	if err := cfg.copyLog(logCopy); err == nil {
		if from, err = logSize(logCopy); err != nil {
			return err
		}
	}

	fmt.Println("== 1. sluis login (alice)")
	if _, err := s.login(ctx); err != nil {
		return fmt.Errorf("sluis login: %w", err)
	}

	// A path of its own, so that a second run finds no secret and `--cas 0` holds.
	name, err := randomB64(9)
	if err != nil {
		return err
	}
	k := &kvSecret{s: s, name: name, path: kvFolder + "/" + name}
	for _, step := range []func(context.Context) error{k.write, k.settings, k.deleteAndBack, k.rotate, k.destroy} {
		if err := step(ctx); err != nil {
			return err
		}
	}
	return auditTrail(cfg, logCopy, from, kvWanted, "the KV smoke passed")
}

// kvSecret is the secret of one run. It has two versions.
type kvSecret struct {
	s          *session
	name, path string
}

func (k *kvSecret) value(version int) string {
	return fmt.Sprintf(`{"note":"made by the KV smoke %s","version":%d}`, k.name, version)
}

// reads checks that both versions can be read and are what was written.
func (k *kvSecret) reads(ctx context.Context) error {
	for v := 1; v <= 2; v++ {
		out, err := k.s.kv(ctx, "", "get", kvStore, k.path, "--version", strconv.Itoa(v))
		if err != nil {
			return err
		}
		if out != k.value(v)+"\n" {
			return fmt.Errorf("sluis kv get --version %d did not print the value that was written", v)
		}
	}
	return nil
}

func (k *kvSecret) write(ctx context.Context) error {
	fmt.Println("== 2. sluis kv put (the value on standard input), get and list")
	for v := 1; v <= 2; v++ {
		out, err := k.s.kv(ctx, k.value(v), "put", kvStore, k.path, "--cas", strconv.Itoa(v-1))
		if err != nil {
			return err
		}
		if want := fmt.Sprintf("version %d\n", v); out != want {
			return fmt.Errorf("sluis kv put printed %q, want %q", out, want)
		}
	}
	if err := k.reads(ctx); err != nil {
		return err
	}
	out, err := k.s.kv(ctx, "", "list", kvStore, kvFolder)
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Split(out, "\n"), k.name) {
		return fmt.Errorf("sluis kv list %s does not name the secret", kvFolder)
	}
	return nil
}

func (k *kvSecret) settings(ctx context.Context) error {
	fmt.Println("== 3. sluis kv metadata: read, and change a setting")
	m, err := k.metadata(ctx)
	if err != nil {
		return err
	}
	if m.CurrentVersion != "2" || m.Etag == "" {
		return fmt.Errorf("sluis kv metadata says current version %q and etag %q, want 2 and an etag", m.CurrentVersion, m.Etag)
	}
	changed, err := k.metadata(ctx, "--if-match", m.Etag, "--max-versions", "5", "--custom", "owner=smoke")
	if err != nil {
		return err
	}
	if changed.MaxVersions != 5 || changed.CustomMetadata["owner"] != "smoke" || changed.Etag == m.Etag {
		return errors.New("sluis kv metadata does not show the settings that were given")
	}
	// Another change under the etag that is old now is refused.
	return k.s.kvExits(ctx, 3, "metadata", kvStore, k.path, "--if-match", m.Etag, "--max-versions", "6")
}

func (k *kvSecret) deleteAndBack(ctx context.Context) error {
	fmt.Println("== 4. sluis kv delete and undelete")
	if _, err := k.s.kv(ctx, "", "delete", kvStore, k.path, "--versions", "1"); err != nil {
		return err
	}
	if err := k.s.kvExits(ctx, 1, "get", kvStore, k.path, "--version", "1"); err != nil {
		return fmt.Errorf("a deleted version: %w", err)
	}
	if _, err := k.s.kv(ctx, "", "undelete", kvStore, k.path, "--versions", "1"); err != nil {
		return err
	}
	return k.reads(ctx)
}

func (k *kvSecret) rotate(ctx context.Context) error {
	fmt.Println("== 5. sluis key rotate (root), sluis kv rewrap, and the values read back")
	generation, err := k.s.cfg.rotateStoreKey(ctx)
	if err != nil {
		return err
	}
	moved, err := k.rewrap(ctx, generation)
	if err != nil {
		return err
	}
	// Both versions of this run were sealed under the older generation.
	if moved < 2 {
		return fmt.Errorf("sluis kv rewrap moved %d versions, want at least the two of this run", moved)
	}
	if moved, err = k.rewrap(ctx, generation); err != nil {
		return err
	}
	if moved != 0 {
		return fmt.Errorf("a second sluis kv rewrap moved %d versions, want none", moved)
	}
	fmt.Printf("store %s: generation %d\n", kvStore, generation)
	if err := k.s.cfg.asksToRetire(ctx, generation); err != nil {
		return err
	}
	return k.reads(ctx)
}

// rewrap runs the command until every page is sealed under the generation, and returns how many versions moved.
func (k *kvSecret) rewrap(ctx context.Context, generation uint32) (moved uint64, err error) {
	for deadline := time.Now().Add(kvNewKeyWait); ; {
		// The object is printed for a run that is not complete too.
		out, err := k.s.kv(ctx, "", "rewrap", kvStore, "--generation", strconv.FormatUint(uint64(generation), 10), "--output", "json")
		var o struct {
			KV struct {
				Rewrap *struct {
					Rewrapped  uint64 `json:"versions_rewrapped"`
					Generation uint32 `json:"generation"`
				} `json:"rewrap"`
			} `json:"kv"`
		}
		if json.Unmarshal([]byte(out), &o) != nil || o.KV.Rewrap == nil {
			return moved, errors.Join(errors.New("sluis kv rewrap did not say what it did"), err)
		}
		moved += o.KV.Rewrap.Rewrapped
		switch {
		case err == nil && o.KV.Rewrap.Generation < generation:
			return moved, fmt.Errorf("sluis kv rewrap ended well under generation %d, want %d", o.KV.Rewrap.Generation, generation)
		case err == nil:
			return moved, nil
		case o.KV.Rewrap.Generation >= generation || !time.Now().Before(deadline):
			return moved, err
		}
		time.Sleep(5 * time.Second)
	}
}

func (k *kvSecret) destroy(ctx context.Context) error {
	fmt.Println("== 6. sluis kv destroy: a version, then the whole secret")
	if _, err := k.s.kv(ctx, "", "destroy", kvStore, k.path, "--versions", "1"); err != nil {
		return err
	}
	if err := k.s.kvExits(ctx, 3, "undelete", kvStore, k.path, "--versions", "1"); err != nil {
		return fmt.Errorf("a destroyed version: %w", err)
	}
	m, err := k.metadata(ctx)
	if err != nil {
		return err
	}
	if len(m.Versions) != 2 || m.Versions[0].State != "VERSION_STATE_DESTROYED" || m.Versions[1].State != "VERSION_STATE_LIVE" {
		return fmt.Errorf("the version table is %v, want version 1 destroyed and version 2 live", m.Versions)
	}
	if err := k.s.kvExits(ctx, 2, "destroy", kvStore, k.path, "--secret"); err != nil {
		return fmt.Errorf("a whole secret with no etag: %w", err)
	}
	if _, err := k.s.kv(ctx, "", "destroy", kvStore, k.path, "--secret", "--if-match", m.Etag); err != nil {
		return err
	}
	if err := k.s.kvExits(ctx, 1, "metadata", kvStore, k.path); err != nil {
		return fmt.Errorf("a destroyed secret: %w", err)
	}
	return nil
}

// kvMeta is what the smoke reads of the metadata in the JSON output.
type kvMeta struct {
	CurrentVersion string            `json:"current_version"`
	MaxVersions    int               `json:"max_versions"`
	CustomMetadata map[string]string `json:"custom_metadata"`
	Etag           string            `json:"etag"`
	Versions       []struct {
		State string `json:"state"`
	} `json:"versions"`
}

func (k *kvSecret) metadata(ctx context.Context, flags ...string) (*kvMeta, error) {
	out, err := k.s.kv(ctx, "", append([]string{"metadata", kvStore, k.path, "--output", "json"}, flags...)...)
	if err != nil {
		return nil, err
	}
	var o struct {
		KV struct {
			Metadata *kvMeta `json:"metadata"`
		} `json:"kv"`
	}
	if json.Unmarshal([]byte(out), &o) != nil || o.KV.Metadata == nil {
		return nil, errors.New("sluis kv metadata printed no metadata")
	}
	return o.KV.Metadata, nil
}

// kv runs `sluis kv` with stdin on its standard input and returns what it printed on standard output.
func (s *session) kv(ctx context.Context, stdin string, args ...string) (string, error) {
	cmd := s.cliCmd(ctx, append([]string{"kv"}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// With --output json the reason is in the object. A command that failed prints no value.
		return stdout.String(), fmt.Errorf("sluis kv %s: %w: %s", args[0], err, firstLine(stderr.String()+stdout.String()))
	}
	return stdout.String(), nil
}

// kvExits runs `sluis kv` and wants it to fail with the exit code.
func (s *session) kvExits(ctx context.Context, code int, args ...string) error {
	_, err := s.kv(ctx, "", args...)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return fmt.Errorf("sluis kv %s ended well, want exit %d", args[0], code)
	case errors.As(err, &exit) && exit.ExitCode() == code:
		return nil
	}
	return fmt.Errorf("want exit %d: %w", code, err)
}

// asRoot is a `sluis` command run as root in a container that has key@'s admin socket, which serves root only. The capability opens a
// socket that key@'s user owns.
func (c *config) asRoot(ctx context.Context, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "docker", append([]string{"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE", //nolint:gosec // the arguments are built here
		"--security-opt", "no-new-privileges:true", "--user", "0:0", "-v", c.project + "_run-key:/run/sluis/key:ro", "-v", c.cli + ":/sluis:ro",
		"--entrypoint", "/sluis", c.image()}, args...)...)
}

// asksToRetire lists the generations of the store's key and asks, as a dry run, to retire the lowest one. The KeyPlan does not name the
// new generation, so the answer is the refusal "least": the run deletes nothing.
func (c *config) asksToRetire(ctx context.Context, newest uint32) error {
	var listed struct {
		Generations struct {
			Newest      uint32 `json:"newest"`
			Generations []struct {
				Generation uint32 `json:"generation"`
				Refused    string `json:"refused"`
			} `json:"generations"`
		} `json:"generations"`
	}
	out, err := c.asRoot(ctx, "key", "generations", "--boundary", kvBoundary, "--store", kvStore, "--output", "json").Output()
	if err != nil || json.Unmarshal(out, &listed) != nil {
		return fmt.Errorf("sluis key generations: %w: %s", err, firstLine(string(out)))
	}
	rows := listed.Generations.Generations
	if listed.Generations.Newest != newest || len(rows) < 2 || rows[len(rows)-1].Generation != newest {
		return fmt.Errorf("sluis key generations printed %s, want the newest generation %d and an older one", firstLine(string(out)), newest)
	}
	out, err = c.asRoot(ctx, "key", "retire", "--boundary", kvBoundary, "--store", kvStore, "--generation",
		strconv.FormatUint(uint64(rows[0].Generation), 10), "--values-moved", "--dry-run", "--output", "json").Output()
	var exit *exec.ExitError
	// A plan of an earlier run can name a generation above the lowest one: the wait is then what stands in the way.
	refusedSo := bytes.Contains(out, []byte(`"least"`)) || bytes.Contains(out, []byte(`"wait"`))
	if !errors.As(err, &exit) || exit.ExitCode() != 3 || !refusedSo {
		return fmt.Errorf("sluis key retire --dry-run: want exit 3 with least or wait: %w: %s", err, firstLine(string(out)))
	}
	return nil
}

// rotateStoreKey runs `sluis key rotate` and returns the new generation of the key of the store.
func (c *config) rotateStoreKey(ctx context.Context) (uint32, error) {
	cmd := c.asRoot(ctx, "key", "rotate", "--boundary", kvBoundary, "--store", kvStore, "--output", "json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return 0, fmt.Errorf("sluis key rotate: %w: %s", err, firstLine(stderr.String()+stdout.String()))
	}
	var o struct {
		Rotate struct {
			Generation uint32 `json:"generation"`
			Already    bool   `json:"already"`
		} `json:"rotate"`
	}
	if json.Unmarshal(stdout.Bytes(), &o) != nil || o.Rotate.Generation < 2 || o.Rotate.Already {
		return 0, fmt.Errorf("sluis key rotate printed %s, want a new generation from 2", firstLine(stdout.String()))
	}
	return o.Rotate.Generation, nil
}
