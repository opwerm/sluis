package keyd

// The pair of this node (ADR 0101). The P-384 half is the wrapping key, which stays in the key store behind the driver. The
// ML-KEM-1024 half is a software key that key@ makes itself and keeps as a file in its state directory, one file for each
// P-384 wrapping key, so that another card or driver never joins the half of the one before, and a switch back finds the
// same pair again.
//
// The file holds the seed of the ML-KEM half. It is never logged, never in an error, never in an audit fact and never in
// what the check command prints, and the buffers that held it are wiped. The key that is made from it stays in memory as
// long as key@ runs, where Go does not wipe it.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"

	"connectrpc.com/connect"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"sluis.id/actors/key/internal/wrap"
	spin "sluis.id/kits/go/pinrelease"
)

const (
	// pairHeader is the first line of the file.
	pairHeader = "sluis key pair v1"
	// pairFileMax is the most that a pair file may hold.
	pairFileMax = 4 << 10
)

// errNoPair says that the state directory holds no pair for this wrapping key.
var errNoPair = errors.New("keyd: there is no pair file for this wrapping key")

// pairFileName is the file of the pair of the wrapping key with the thumbprint: it is named by that key's recipient label,
// never by the label of the pair.
func pairFileName(thumb string) string { return "pair-" + recipientLabel(thumb) + ".key" }

// pairFileRefused says why the file is not used, and what the operator can do. It never quotes the file.
func pairFileRefused(path, why string) error {
	return fmt.Errorf("the pair file %s %s: key@ makes no new pair in its place. Put back the file as key@ wrote it, a regular file of key@'s user with mode 0600; or remove it, and key@ makes a new pair, which the KeyPlan must then list and another node must wrap every data key for", path, why)
}

// pairText is the content of a pair file. The caller wipes it.
func pairText(thumb string, seed []byte, label string) []byte {
	b := make([]byte, 0, 512) // large enough for all four lines, so that no copy of the seed is left behind by a growth
	b = append(b, pairHeader+"\n"+thumb+"\n"...)
	b = base64.StdEncoding.AppendEncode(b, seed)
	return append(b, "\n"+label+"\n"...)
}

// readPair reads the pair file of the wrapping key, whose thumbprint is thumb and whose public key is point. The file must
// be a regular file of the user uid with mode 0600, and exactly what key@ writes for this key: its lines in one spelling,
// this key's thumbprint, and the label that the seed and point give. errNoPair when there is none.
func readPair(dir, thumb string, point *ecdh.PublicKey, agree wrap.PairAgree, uid int) (*wrap.PairPrivate, error) {
	path := filepath.Join(dir, pairFileName(thumb))
	// No link is followed, and the open does not wait on a pipe: what is checked is what is read.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // key@'s own state directory
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, errNoPair
	case errors.Is(err, syscall.ELOOP):
		return nil, pairFileRefused(path, "is a link")
	case err != nil:
		return nil, pairFileRefused(path, "cannot be opened")
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	switch {
	case err != nil:
		return nil, pairFileRefused(path, "cannot be read")
	case !fi.Mode().IsRegular():
		return nil, pairFileRefused(path, "is not a regular file")
	case !ownedBy(fi, uid):
		return nil, pairFileRefused(path, "is not owned by key@'s user")
	case fi.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o600:
		return nil, pairFileRefused(path, "does not have the mode 0600")
	}
	// One byte more than the bound, to see a file that is over it. The buffer does not grow, so it holds the only copy.
	buf := make([]byte, pairFileMax+1)
	defer clear(buf)
	n, err := io.ReadFull(f, buf)
	switch {
	case err == nil:
		return nil, pairFileRefused(path, "is larger than a pair file can be")
	case !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF):
		return nil, pairFileRefused(path, "cannot be read")
	}
	return parsePair(path, buf[:n], thumb, point, agree)
}

// parsePair reads the content of a pair file strictly. path names the file in the errors, which quote nothing of it.
func parsePair(path string, b []byte, thumb string, point *ecdh.PublicKey, agree wrap.PairAgree) (*wrap.PairPrivate, error) {
	damaged := func() error { return pairFileRefused(path, "is damaged") }
	lines := bytes.Split(b, []byte("\n"))
	if len(lines) != 5 || len(lines[4]) != 0 || string(lines[0]) != pairHeader {
		return nil, damaged()
	}
	if string(lines[1]) != thumb {
		if spin.IsThumbprint(string(lines[1])) {
			return nil, pairFileRefused(path, "is of another wrapping key than the one of the key store")
		}
		return nil, damaged()
	}
	if len(lines[2]) != base64.StdEncoding.EncodedLen(wrap.PairSeedSize) {
		return nil, damaged()
	}
	seed := make([]byte, base64.StdEncoding.DecodedLen(len(lines[2])))
	defer clear(seed)
	n, err := base64.StdEncoding.Strict().Decode(seed, lines[2])
	if err != nil || n != wrap.PairSeedSize {
		return nil, damaged()
	}
	p, err := wrap.NewPairPrivate(seed[:n], point, agree)
	if err != nil {
		return nil, damaged()
	}
	// The label detects a changed seed. The whole content is compared with what key@ would write, so that there is one
	// spelling: the decoder above passes over a carriage return.
	want := pairText(thumb, seed[:n], p.Public().Label())
	defer clear(want)
	if !bytes.Equal(b, want) {
		return nil, damaged()
	}
	return p, nil
}

// makePair makes the pair file of the wrapping key when there is none: a new seed in a temporary file with mode 0600, synced,
// then linked to its name. A link never replaces a file, so of two processes one makes the pair and the other leaves it.
// The directory is synced, so the pair is durable before it is used. A temporary file that a crash left is never read.
func makePair(dir, thumb string, point *ecdh.PublicKey, agree wrap.PairAgree) error {
	seed := make([]byte, wrap.PairSeedSize)
	defer clear(seed)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("keyd: random: %w", err)
	}
	p, err := wrap.NewPairPrivate(seed, point, agree)
	if err != nil {
		return err
	}
	text := pairText(thumb, seed, p.Public().Label())
	defer clear(text)
	name := pairFileName(thumb)
	f, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(text)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Link(tmp, filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := os.Remove(tmp); err != nil {
		return err
	}
	d, err := os.Open(dir) //nolint:gosec // key@'s own state directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// loadPair reads the pair of this node, and makes it first when there is none. Only the serving process calls it, after the
// keys of the key store are known and before its first call to store@, so that a node whose store@ is down has its pair too.
func (s *Server) loadPair() error {
	dir, thumb := s.cfg.StateDir, s.wrappingID
	p, err := readPair(dir, thumb, s.wrappingPub, s.agree, os.Getuid())
	if errors.Is(err, errNoPair) {
		if err := makePair(dir, thumb, s.wrappingPub, s.agree); err != nil {
			return fmt.Errorf("the pair file %s cannot be made: %w", filepath.Join(dir, pairFileName(thumb)), err)
		}
		if p, err = readPair(dir, thumb, s.wrappingPub, s.agree, os.Getuid()); err == nil {
			slog.Info("there was no pair file: the pair of this node was made", "pair_label", p.Public().Label())
		}
	}
	if err != nil {
		return err
	}
	s.pair, s.pairLabel = p, p.Public().Label()
	return nil
}

// agree is the P-384 half of the pair: one key agreement by the key store.
func (s *Server) agree(ctx context.Context, peer *ecdh.PublicKey) ([]byte, error) {
	res, err := s.driver.Ecdh(ctx, connect.NewRequest(&keyv1alpha1.EcdhRequest{Purpose: wrappingPurpose, PeerPublic: peer.Bytes()}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetSharedSecret(), nil
}

// warnOwnPair warns, once for each planned label, when a KeyPlan of pairs lists this node's P-384 key with another
// ML-KEM-1024 half than the one of its pair file: the file was lost or replaced, or the plan is wrong. Both labels are public.
func (s *Server) warnOwnPair(pairs *spin.PlanPairs) {
	planned, ok := pairs.NodeOf(s.keys[wrappingPurpose].spki)
	if !ok || planned.Label == s.pairLabel {
		return
	}
	if _, dup := s.reported.LoadOrStore("own-pair:"+planned.Label, struct{}{}); dup {
		return
	}
	slog.Warn("the KeyPlan lists this node's P-384 key with another ML-KEM-1024 half than its pair file holds (was the file lost?): no wrap of the listed pair is opened; list the pair that key check prints, and another node wraps the data keys for it",
		"planned_pair_label", planned.Label, "pair_label", s.pairLabel)
}
