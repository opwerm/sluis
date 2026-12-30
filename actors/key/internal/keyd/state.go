package keyd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"sluis.id/kits/go/pinrelease"
)

// key@'s own durable local state is a directory that the platform makes for it (--state-dir: the key-store directory of
// the board, the local volume), 0700, and never store@'s. What key@ keeps in it is the set of keys it has seen revoked
// (stickyFile, below): a revocation is sticky, so that it survives a restart and a change of the source. No configuration
// is signed and no document has a seq, so there is no mark of a highest document any more: the rollback floor of the
// signed configuration is gone, by decision.
//
// A node whose state is gone (a new disk, a purged volume, a first start) has no sticky set and starts from the source
// alone, as it starts with no KeyRevocation item written yet; the items of KeyRevocation that store@ keeps are the other
// record, and key@ reads the source again at every reload.
//
// The audit fact of a declaration waits there in a file of its own until the audit transport has it (unsent.go). The operator of a restore puts
// one more file there (restoremaker.go).

// stickyFile is the file of the sticky set in the state directory.
const stickyFile = "revocations.sticky"

// stickyHeader is the first line of the file.
const stickyHeader = "sluis key revocations sticky set v1"

// checkStateDir refuses a state directory that is missing, that is not key@'s own (another owner than key@'s uid), or
// that group or world can reach, as it refuses the run directory. The platform makes it; key@ does not.
func checkStateDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return fmt.Errorf("state directory %s is missing", dir)
	}
	if !ownedBy(fi, os.Getuid()) {
		return fmt.Errorf("state directory %s is not owned by key@'s user", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("state directory %s is open to group or world", dir)
	}
	return nil
}

// ownedBy reports whether the file belongs to the uid. A file whose owner cannot be read is not owned.
func ownedBy(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(uid)
}

// prepareState checks the state directory and reads the sticky set of revoked keys into the server, before anything is
// read from the source. save says whether this process will write the file: the serving process does, the check command
// only reads it.
func (s *Server) prepareState(save bool) error {
	if s.cfg.StateDir == "" {
		return errors.New("keyd: no state directory")
	}
	if err := checkStateDir(s.cfg.StateDir); err != nil {
		return err
	}
	s.saveState = save
	maker, err := readRestoreMaker(s.cfg.StateDir, os.Getuid())
	if err != nil {
		return err
	}
	if maker != "" {
		s.restorer.Store(&maker)
	}
	if save {
		s.restoreUnsent()
	}
	return s.declarations.restore(s.cfg.StateDir)
}

// stickyEntry is one key that key@ has seen revoked, or one recipient, whose name is stickyRecipient and its label.
type stickyEntry struct {
	reason string // the reason code of the declaration that revoked it
	// fromSource says that the key was named by the document of the config source at some time, so that its disappearance
	// from the source is a removal worth a fact; a key that only the admin socket revoked was never in the source.
	fromSource bool
	// removed says that the removal of the key from the source has been reported, so that it is reported once, and again only
	// after the key came back and went again.
	removed bool
}

// text writes the sticky set: the header, then one line for each key, in the order of the kids.
func stickyText(m map[string]stickyEntry) string {
	kids := make([]string, 0, len(m))
	for k := range m {
		kids = append(kids, k)
	}
	slices.Sort(kids)
	var b strings.Builder
	b.WriteString(stickyHeader + "\n")
	for _, k := range kids {
		e := m[k]
		fmt.Fprintf(&b, "%s %s %s %s\n", k, e.reason, flag01(e.fromSource), flag01(e.removed))
	}
	return b.String()
}

func flag01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// validSticky says whether a name of the sticky set is a key id or a recipient.
func validSticky(name string) bool {
	if label, ok := strings.CutPrefix(name, stickyRecipient); ok {
		return pinrelease.IsPairLabel(label)
	}
	return kidPattern.MatchString(name)
}

// parseSticky reads the file strictly. A file that does not parse is an error: key@ does not start on a damaged file and
// does not guess, because a guessed set is one the thief could have chosen; the operator removes it knowing why.
func parseSticky(b []byte) (map[string]stickyEntry, error) {
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) == 0 || lines[0] != stickyHeader {
		return nil, errors.New("not a sticky set")
	}
	out := map[string]stickyEntry{}
	for _, l := range lines[1:] {
		f := strings.Split(l, " ")
		if len(f) != 4 || !validSticky(f[0]) || !slices.Contains(reasonCodes, f[1]) ||
			(f[2] != "0" && f[2] != "1") || (f[3] != "0" && f[3] != "1") {
			return nil, errors.New("not a sticky set")
		}
		if _, dup := out[f[0]]; dup {
			return nil, errors.New("not a sticky set")
		}
		out[f[0]] = stickyEntry{reason: f[1], fromSource: f[2] == "1", removed: f[3] == "1"}
	}
	return out, nil
}

// restore reads the sticky file of the state directory. The file is key@'s own: a regular file, key@'s, and 0600. Another
// owner, wider bits or a link is a file that something else could have written.
func (d *declarations) restore(dir string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.setSticky(map[string]stickyEntry{})
	path := filepath.Join(dir, stickyFile)
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil // a first start: nothing to restore
	}
	if err != nil {
		return fmt.Errorf("the sticky set of revoked keys cannot be read: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o177 != 0 || !ownedBy(fi, os.Getuid()) {
		return fmt.Errorf("the sticky set %s is not key@'s own regular file with mode 0600: remove it to start without one, knowing that key@ then forgets the keys it has seen revoked", path)
	}
	b, err := os.ReadFile(path) //nolint:gosec // key@'s own state directory, checked above
	if err != nil {
		return fmt.Errorf("the sticky set of revoked keys cannot be read: %w", err)
	}
	m, err := parseSticky(b)
	if err != nil {
		return fmt.Errorf("the sticky set in %s is damaged (%w): remove it to start without one, knowing that key@ then forgets the keys it has seen revoked", path, err)
	}
	d.setSticky(m)
	return nil
}

// writeStateFile saves a file of the state directory durably: a temporary file, synced, renamed over the file, and the
// directory synced. A revocation whose sticky set cannot be saved is not taken.
func (s *Server) writeStateFile(file, text string) error {
	dir := s.cfg.StateDir
	f, err := os.CreateTemp(dir, file+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.WriteString(text); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, file)); err != nil {
		return err
	}
	d, err := os.Open(dir) //nolint:gosec // key@'s own state directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
