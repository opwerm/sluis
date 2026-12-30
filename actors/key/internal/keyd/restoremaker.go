package keyd

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	spin "sluis.id/kits/go/pinrelease"
)

// A restore gives this node its data keys as wraps that a recovery pair made (`store restore prepare`), and key@ by itself opens only
// wraps that a node of the KeyPlan made. So the operator of the restore names that pair on the node itself, in a file that no other
// actor can write: the label of the pair. While it is there, wraps by that one pair are opened too. This node then makes its own of each and deletes those of the pair, and when a walk over every tenant
// finds none left key@ removes the file.
//
// The label only chooses: the public halves come from recovery_keys of the KeyPlan, and a label that is not there chooses nothing.

// restoreMakerFile is the file in the state directory: the label and a newline.
const restoreMakerFile = "restore-maker"

// readRestoreMaker reads the file; "" when there is none. It is key@'s own or root's, and nobody else can write it.
func readRestoreMaker(dir string, uid int) (string, error) {
	path := filepath.Join(dir, restoreMakerFile)
	refused := func(why string) (string, error) {
		return "", errors.New("the file " + path + " " + why + ": write it again, or remove it when no restore is under way")
	}
	// No link is followed, and the open does not wait on a pipe: what is checked is what is read.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // key@'s own state directory
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	case errors.Is(err, syscall.ELOOP):
		return refused("is a link")
	case err != nil:
		return refused("cannot be opened by key@'s user")
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	switch {
	case err != nil:
		return refused("cannot be read")
	case !fi.Mode().IsRegular():
		return refused("is not a regular file")
	case !ownedBy(fi, uid) && !ownedBy(fi, 0):
		return refused("is not owned by key@'s user or root")
	case fi.Mode().Perm()&0o022 != 0:
		return refused("can be written by its group or by everybody")
	}
	b, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return refused("cannot be read")
	}
	label, ok := strings.CutSuffix(string(b), "\n")
	if !ok || spin.CheckRecipients([]string{label}) != nil {
		return refused("does not hold the label of a pair and a newline")
	}
	return label, nil
}

// restoreMaker is the label of the pair whose wraps are opened because of a restore, or "".
func (s *Server) restoreMaker() string {
	if p := s.restorer.Load(); p != nil {
		return *p
	}
	return ""
}

// planMakers are the pairs whose wraps this node opens, by label: the nodes of the plan, this one among them when it is listed, and
// while a restore is not finished the recovery pair that the operator named.
func (s *Server) planMakers(plan *configv2alpha1.KeyPlan) (map[string]*wrap.PairPublic, error) {
	least, err := leastGenerations(plan)
	if err != nil {
		return nil, err
	}
	s.least.Store(&least)
	out := map[string]*wrap.PairPublic{}
	restorer := s.restoreMaker()
	for i, public := range slices.Concat(plan.GetNodeKeys(), plan.GetRecoveryKeys()) {
		p, err := wrap.ParsePairPublic(public)
		if err != nil {
			return nil, errors.New("keyd: a pair of the KeyPlan does not parse")
		}
		if label := p.Label(); i < len(plan.GetNodeKeys()) || label == restorer {
			out[label] = p
		}
	}
	return out, nil
}

// warnRestore says that a restore is not finished, and whether the plan knows the pair.
func (s *Server) warnRestore(pairs spin.PlanPairs) {
	label := s.restoreMaker()
	if label == "" {
		return
	}
	if !slices.ContainsFunc(pairs.Recovery, func(p spin.Pair) bool { return p.Label == label }) {
		slog.Error("the file restore-maker names a pair that recovery_keys of the KeyPlan does not list: none of its wraps is opened", "maker", label)
		return
	}
	slog.Warn("a restore is not finished: the data key wraps that this recovery pair made for this node are opened too", "maker", label)
}

// endRestore removes the file after a walk that found no wrap by the pair for this node. While the plan does not list the pair, or a
// data key has no wrap for this node at all, it stays: the restore did not give this node what it should. The caller holds rewrapMu.
func (s *Server) endRestore(ctx context.Context, p *pass) {
	label := s.restoreMaker()
	if label == "" || ctx.Err() != nil {
		return
	}
	if p.makers[label] == nil || p.waiting > 0 {
		slog.Error("the restore is not finished: the file restore-maker names a pair that recovery_keys of the KeyPlan does not list, or data keys have no wrap for this node. Correct it, or remove the file and start key@ again",
			"maker", label, "listed", p.makers[label] != nil, "data_keys_without_a_wrap", p.waiting)
		return
	}
	if err := os.Remove(filepath.Join(s.cfg.StateDir, restoreMakerFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("the restore is finished, and the file restore-maker cannot be removed: remove it", "maker", label, "err", err)
		return
	}
	s.restorer.Store(nil)
	slog.Info("the restore is finished: this node made its own wrap of every data key, and opens none by the recovery pair any more", "maker", label)
}
