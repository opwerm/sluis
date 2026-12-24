package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// The KV smoke (`just local-kv-smoke`): alice signs in, writes a secret into the store `dev` from standard input, reads it,
// lists its folder and reads its metadata, each with the real `sluis kv`, through the forwarder, entry and kv. The records
// of the run are found in the audit log and `sluis audit verify` checks the log.

// kvWanted are the records of the run that must be in the log.
var kvWanted = []string{"entry.kv", "exchange.token", "kv.write", "kv.read", "kv.list", "kv.metadata.read"}

const (
	kvStore  = "dev" // tests/installations/local/config/kv-store.json
	kvFolder = "smoke"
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
	path := kvFolder + "/" + name
	value := `{"note":"made by the KV smoke ` + name + `"}`

	fmt.Println("== 2. sluis kv put (the value on standard input)")
	out, err := s.kv(ctx, value, "put", kvStore, path, "--cas", "0")
	if err != nil {
		return err
	}
	if out != "version 1\n" {
		return fmt.Errorf("sluis kv put printed %q, want version 1", out)
	}

	fmt.Println("== 3. sluis kv get, list and metadata")
	if out, err = s.kv(ctx, "", "get", kvStore, path); err != nil {
		return err
	}
	if out != value+"\n" {
		return errors.New("sluis kv get did not print the value that was written")
	}
	if out, err = s.kv(ctx, "", "list", kvStore, kvFolder); err != nil {
		return err
	}
	if !slices.Contains(strings.Split(out, "\n"), name) {
		return fmt.Errorf("sluis kv list %s does not name the secret", kvFolder)
	}
	if out, err = s.kv(ctx, "", "metadata", kvStore, path, "--output", "json"); err != nil {
		return err
	}
	var meta struct {
		KV struct {
			Metadata struct {
				CurrentVersion string `json:"current_version"`
			} `json:"metadata"`
		} `json:"kv"`
	}
	if json.Unmarshal([]byte(out), &meta) != nil || meta.KV.Metadata.CurrentVersion != "1" {
		return errors.New("sluis kv metadata does not say that the current version is 1")
	}
	return auditTrail(cfg, logCopy, from, kvWanted, "the KV smoke passed")
}

// kv runs `sluis kv` with stdin on its standard input and returns what it printed on standard output.
func (s *session) kv(ctx context.Context, stdin string, args ...string) (string, error) {
	cmd := s.cliCmd(ctx, append([]string{"kv"}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("sluis kv %s: %w: %s", args[0], err, firstLine(stderr.String()))
	}
	return stdout.String(), nil
}
