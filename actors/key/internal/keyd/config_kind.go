package keyd

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/truvity/sluis/v2/kits/go/configpayload"
)

// key@ does not take a config kind it acts on from store@ as a decoded item. A compromised store@ could serve a KeyPlan
// that lists its own key and receive every new data key (ADR 0006, "Who may receive a wrap"; REQ-KEYS-075), or a
// Boundary that says development and relaxes the floor of the software key driver in production (ADR 0006, "Floors in
// code"; REQ-KEYS-111). So for each of these kinds key@ reads the plain payload itself, from a read-only path of its
// boundary's config source (--config-dir), and reads the kind from those bytes. What store@ says about the kind is never
// used.
//
// No configuration is signed. What makes the bytes trustworthy is the path they travel: the source is written by the
// review of the repository that holds the configuration and by nobody on the node, store@'s user cannot write the
// directory, and key@ reads it under its own workload identity, read-only. key@ trusts the source it reads, not store@.

// configKind is one config kind that key@ reads from its source, and what it holds of it: the value last read.
type configKind[T proto.Message] struct {
	kind   string // the registry name of the kind
	label  string // how the errors and the audit fact name it: KeyPlan, Boundary
	op     string // the op of the audit fact
	reason string // the reason of the audit fact
	file   string // the file of the document in the config directory
	decode func([]byte) (T, error)

	mu   sync.Mutex // one read and decode at a time
	last *held[T]
}

// held is the value key@ last read and accepted, with the SHA-384 of its document, and the document itself, which the
// card driver reads again, from the source, for a PIN release (pinrelease.go).
type held[T proto.Message] struct {
	value  T
	sha384 string
	doc    []byte
}

// The files of the documents key@ reads, in the config directory. The names are the ones the file driver of store@ reads
// for the kind (`<kebab-case name of the kind>.jws`: the driver hard-codes the extension; what the file holds is the
// plain payload).
const (
	planFile     = "key-plan.jws"
	boundaryFile = "boundary.jws"
	// declarationFile holds the key revocation declaration that the ceremony publishes as plain config (declaration.go).
	declarationFile = "key-revocation-declaration.jws"
)

// errNoSource is a document of the source that cannot be read.
var errNoSource = errors.New("the document cannot be read from the config directory")

// readSource reads one document of the config directory, to at most configpayload.MaxDocument bytes. A document that is
// absent or that cannot be read is errNoSource (and os.ErrNotExist when it is absent); a document over the bound is refused.
func readSource(dir, file string) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, file)) //nolint:gosec // key@'s own read-only config directory, named by the operator
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", errNoSource, os.ErrNotExist)
		}
		return nil, errNoSource
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, configpayload.MaxDocument+1))
	if err != nil {
		return nil, errNoSource
	}
	if len(b) > configpayload.MaxDocument {
		return nil, errors.New("the document is larger than the bound")
	}
	return b, nil
}

// readKind reads the document of the kind, decodes its plain payload and returns the value.
//
// A document that is refused (one that is signed, not plain, a payload that is not the kind, a file that cannot be read)
// never reaches the caller. If key@ already holds a value it keeps using that one, audits the refusal once, and logs it;
// if it holds none (a start), the refusal is the error, so key@ does not start.
//
// What this guards, and what it does not: there is no seq and no mark, so a document older than the one key@ holds is
// taken like any other: the source says what is in force, and an older document is a change of the source that its own
// review decided. That is the owner's decision (no configuration is signed, the rollback floor is gone); the source's
// write path is what stands between a thief and an older document.
func readKind[T proto.Message](ctx context.Context, s *Server, k *configKind[T]) (T, error) {
	v, _, err := readKindDoc(ctx, s, k)
	return v, err
}

// readKindDoc is readKind that also returns the document of the value it returns: the one it just read, or the one it
// holds when the source's is refused.
func readKindDoc[T proto.Message](ctx context.Context, s *Server, k *configKind[T]) (T, []byte, error) {
	var zero T
	k.mu.Lock()
	defer k.mu.Unlock()
	doc, err := readSource(s.cfg.ConfigDir, k.file)
	if err == nil {
		err = configpayload.RefuseSigned(doc)
	}
	var value T
	if err == nil {
		if k.last != nil && bytes.Equal(k.last.doc, doc) {
			return proto.Clone(k.last.value).(T), bytes.Clone(k.last.doc), nil // the same document again
		}
		value, err = k.decode(doc)
	}
	if err != nil {
		heldValue, err := refusedKind(ctx, s, k, doc, err)
		if err != nil {
			return zero, nil, err
		}
		return heldValue, bytes.Clone(k.last.doc), nil
	}
	sum := sha512.Sum384(doc)
	k.last = &held[T]{value: value, sha384: hex.EncodeToString(sum[:]), doc: bytes.Clone(doc)}
	return proto.Clone(value).(T), bytes.Clone(doc), nil
}

// refusedKind reports a document that was refused: one audit fact and one log line for each distinct document and
// reason, never the document. It returns the value key@ already holds, or the refusal when it holds none.
func refusedKind[T proto.Message](ctx context.Context, s *Server, k *configKind[T], doc []byte, why error) (T, error) {
	var zero T
	sum := sha512.Sum384(doc)
	key := k.op + ":" + hex.EncodeToString(sum[:]) + ":" + why.Error()
	keeps := k.last != nil
	if _, dup := s.reported.LoadOrStore(key, struct{}{}); !dup {
		slog.Warn("the "+k.label+" of the config source is refused", "why", why.Error(), "keeps_the_held_one", keeps)
		s.audit(ctx, Event{
			Action: ActionRefuse, Failure: true, Reason: k.reason,
			Fields: map[string]any{"op": k.op, "why": why.Error(), "keeps_the_verified_one": keeps, "document_sha384": hex.EncodeToString(sum[:])},
		})
	}
	if keeps {
		return proto.Clone(k.last.value).(T), nil
	}
	return zero, fmt.Errorf("%s/default: the %s of the config source is refused: %w", k.op, k.label, why)
}
