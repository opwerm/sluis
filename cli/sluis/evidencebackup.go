package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// An entry sealed under a data key of the purpose `evidence` cannot be opened again once every node is lost, unless a backup holds that
// key. `key rotate --purpose evidence` therefore asks exporter@ on this node for a backup and waits for it, and `key generations`
// warns while no recorded backup holds the newest generation. Both run as root and read the job's own state file
// (backup-archive.md, "The backup job"): it says when the last stored archive was begun, and an archive that began after a key
// was made read that key. Nothing here opens an archive.

// evidenceWarning is the name of the warning, which `boards-key-check` prints too.
const evidenceWarning = "evidence-key-not-backed-up"

// stateRootDefault is where the units keep their state: <root>/<boundary>/exporter/job-state.json.
const stateRootDefault = "/var/lib/sluis-state"

// backupWait and backupPoll bound how long a rotation waits for the backup that it asked for.
const (
	backupWait = 2 * time.Minute
	backupPoll = 2 * time.Second
)

// jobStateMax is more than the job's state file can be.
const jobStateMax = 1 << 20

// madeAtFloor is the time before which no node with a synchronised clock made a key, as key@ takes it.
var madeAtFloor = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// The states of backupOut.
const (
	backupHeld    = "held"
	backupNotHeld = "not-held"
	backupUnknown = "unknown"
)

// backupOut is the `backup` member of `key rotate` and `key generations` for an evidence key.
type backupOut struct {
	// State is `held` when a recorded backup began after the key was made, `not-held` when none did, and `unknown` when that cannot be
	// told. It is about this node's record alone, and says nothing about whether the archive opens.
	State string `json:"state"`
	// BeganAt is when that backup began, when there is one.
	BeganAt string `json:"began_at,omitempty"`
	// Says is the same in words.
	Says string `json:"says"`
}

// lastBackupBegan is when the newest archive that this node records as stored and announced was begun; the zero time when it records
// none. The fields it reads are pinned by tests/testdata/exporter/job-state.json, which this package and exporter@ (state.rs) test.
func (a *app) lastBackupBegan() (time.Time, error) {
	if a.boundary == "" || !validBoundary(a.boundary) {
		return time.Time{}, errors.New("no boundary is named, so the state of exporter@ is not found: name it with --boundary")
	}
	root := a.stateRoot
	if root == "" {
		root = stateRootDefault
	}
	path := filepath.Join(root, a.boundary, "exporter", "job-state.json")
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return time.Time{}, nil
	case err != nil:
		return time.Time{}, fmt.Errorf("the state of exporter@ cannot be read (%s): run the command as root", path)
	case !info.Mode().IsRegular():
		return time.Time{}, fmt.Errorf("the state of exporter@ is not a file (%s)", path)
	}
	f, err := os.Open(path) //nolint:gosec // the fixed state file of exporter@ of a checked boundary
	if err != nil {
		return time.Time{}, fmt.Errorf("the state of exporter@ cannot be read (%s): run the command as root", path)
	}
	defer func() { _ = f.Close() }()
	text, err := io.ReadAll(io.LimitReader(f, jobStateMax))
	var state struct {
		Pending *struct {
			Path string `json:"path"`
		} `json:"pending"`
		Last *struct {
			At   int64  `json:"at"`
			Path string `json:"path"`
		} `json:"last"`
	}
	if err != nil || json.Unmarshal(text, &state) != nil {
		return time.Time{}, fmt.Errorf("the state of exporter@ is not what it writes (%s)", path)
	}
	// An archive that is still pending has no fact in the audit log yet: it is not finished.
	if state.Last == nil || state.Last.At <= 0 || state.Pending != nil && state.Pending.Path == state.Last.Path {
		return time.Time{}, nil
	}
	return time.Unix(state.Last.At, 0).UTC(), nil
}

// askAgain is the command that asks exporter@ for a backup by hand.
func (a *app) askAgain() string {
	return "systemctl kill -s SIGUSR1 sluis-exporter@" + a.boundary + ".service"
}

// generationsBackup says whether a recorded backup holds the generations of an evidence key that are in the store.
func (a *app) generationsBackup(rows []generationOut) *backupOut {
	var newest time.Time
	var newestOf, undated uint32
	found := false
	for _, g := range rows {
		if !g.Item {
			continue
		}
		found = true
		made, err := time.Parse(time.RFC3339, g.MadeAt)
		if err != nil || made.Before(madeAtFloor) {
			undated = g.Generation
			continue
		}
		if !made.Before(newest) {
			newest, newestOf = made, g.Generation
		}
	}
	if !found {
		return nil
	}
	warning := "WARNING " + evidenceWarning + ": "
	began, err := a.lastBackupBegan()
	switch {
	case err != nil:
		return &backupOut{State: backupUnknown, Says: warning + "whether a backup holds these generations cannot be told: " + err.Error()}
	case !began.IsZero() && newestOf != 0 && !began.After(newest):
	case began.IsZero():
	case undated != 0:
		return &backupOut{State: backupUnknown, BeganAt: began.Format(time.RFC3339), Says: warning + fmt.Sprintf(
			"whether a backup holds generation %d cannot be told, because it does not say when it was made. `just boards-key-check` also reads when its wraps were made.", undated)}
	default:
		return &backupOut{State: backupHeld, BeganAt: began.Format(time.RFC3339), Says: "A backup that began at " + began.Format(time.RFC3339) +
			", after the newest generation was made, is recorded on this node as stored. That it opens was not checked."}
	}
	which := fmt.Sprintf("generation %d was made", newestOf)
	if newestOf == 0 {
		which = fmt.Sprintf("generation %d was made (it does not say when)", undated)
	}
	return &backupOut{State: backupNotHeld, Says: warning + "this node records no finished backup that began after " + which +
		". Entries sealed under it cannot be opened again after all nodes are lost. A backup that another node made is not seen here. " +
		"Ask for one with `" + a.askAgain() + "`."}
}

// rotationBackup asks exporter@ on this node for a backup and waits for one that began after the new generation was made. It is called
// after key@ answered, so the generation exists.
func (a *app) rotationBackup(ctx context.Context) *backupOut {
	const older = " An older archive cannot be restored together with the audit log."
	fail := func(why string) *backupOut {
		again := ""
		if a.boundary != "" {
			again = " Ask again with `" + a.askAgain() + "`."
		}
		return &backupOut{State: backupNotHeld, Says: "WARNING " + evidenceWarning + ": could not confirm a backup that holds the new key: " + why +
			". Until one is stored, entries sealed under this generation cannot be opened again after all nodes are lost." + again + older}
	}
	made := a.now()
	if _, err := a.lastBackupBegan(); err != nil {
		return fail(err.Error())
	}
	// The record counts whole seconds: a run that is asked for in the next second is later than the key for certain.
	if err := a.pause(ctx, time.Second); err != nil {
		return fail("the wait was stopped")
	}
	ask := a.askBackup
	if ask == nil {
		ask = askExporter
	}
	if err := ask(ctx, a.boundary); err != nil {
		return fail("exporter@ could not be asked: " + err.Error())
	}
	_, _ = fmt.Fprintf(a.stderr, "Asked exporter@ for a backup; waiting up to %s for it.\n", backupWait)
	for range int(backupWait / backupPoll) {
		if err := a.pause(ctx, backupPoll); err != nil {
			return fail("the wait was stopped")
		}
		began, err := a.lastBackupBegan()
		if err != nil {
			return fail(err.Error())
		}
		if began.Unix() > made.Unix() {
			return &backupOut{State: backupHeld, BeganAt: began.Format(time.RFC3339), Says: "A backup is finished: it began at " +
				began.Format(time.RFC3339) + ", after the new generation was made, and the destination took it. That it opens was not checked: " +
				"verify it with `store restore prepare` and a copy of the audit log." + older}
		}
	}
	return fail(fmt.Sprintf("none was recorded within %s; look at the log of exporter@, and check that there is a BackupPlan", backupWait))
}

// askExporter sends SIGUSR1 to the exporter unit of the boundary, which asks its backup job for a run.
func askExporter(ctx context.Context, boundary string) error {
	for _, path := range systemctlPaths {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		unit := "sluis-exporter@" + boundary + ".service"
		cmd := exec.CommandContext(ctx, path, "kill", "--kill-who=main", "--signal=SIGUSR1", unit) //nolint:gosec // the host's own systemctl at a fixed path, with a checked boundary
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl kill %s failed: %s", unit, firstLine(out))
		}
		return nil
	}
	return errors.New("systemctl was not found at its fixed places")
}

// firstLine is the first line of the output of a command, for an error message.
func firstLine(out []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	if line == "" {
		return "no output"
	}
	return line
}
