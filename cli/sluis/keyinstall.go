package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"connectrpc.com/connect"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/handoff"
)

// installedOut is one entry of the `installed` member of the JSON object of `sluis key install`.
type installedOut struct {
	Stem    string   `json:"stem"`
	Outcome string   `json:"outcome"` // installed, already-installed, refused, no-answer or skipped
	Reasons []string `json:"reasons,omitempty"`
	// NotRun names the checks of the contract that could not run for this answer, such as the trust sequence when no
	// root list is held. A check that cannot run is never reported as passed.
	NotRun []string `json:"not_run,omitempty"`
}

// maxAnswerFile bounds a file of an answer that is read whole.
const maxAnswerFile = 1 << 20

// Why a request or its answer is skipped: the reasons of the outcome "skipped".
const (
	skipAnotherKey       = "another-key"       // the request is not for the key that key@ holds: another node, boundary or key
	skipOlderAnswer      = "older-answer"      // another answer holds a certificate that ends later
	skipOlderCertificate = "older-certificate" // its answer fails a check, and its certificate starts earlier and ends no later than the installed one
	skipChooseStem       = "choose-stem"       // it passes, and so does another that cannot be chosen over it
	skipUnreadable       = "unreadable"        // the request cannot be read and has no answer
)

// installCommand is `sluis key install DIR`: of the requests this node made for the key of the named boundary, it reads the
// answers in DIR, runs the requester's checks of the hand-off contract and only then hands the certificate of the newest
// good one to key@. When good answers answer requests that ask different things it installs none and asks for --stem. An
// answer that fails a check, or cannot be read, exits 3 with the contract's code, unless its own certificate starts
// earlier than the one that is installed and ends no later.
func (a *app) installCommand() command {
	var requests, bundle, rootList, socket, stem string
	var minSequence int64
	var pins repeated
	var acceptUnanchored, replace bool
	return command{
		name: "key install",
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&requests, "requests", defaultRequestDir, "the directory `key request` wrote to: the requests the answers are checked against")
			fs.StringVar(&bundle, "ca-bundle", "", "the CA bundle: the certificates that anchor the answers (the file of trust.ca_bundle)")
			fs.StringVar(&rootList, "root-list", "", "the signed root list (root-list.json, with root-list.jws beside it), when sluis holds one")
			fs.Var(&pins, "root-pin", "an initial pin: the x509_spki_sha256 of a root this host was installed to trust; repeat for each")
			fs.Int64Var(&minSequence, "min-sequence", 0, "the lowest root list sequence to accept, given with the --root-pin pins on the same channel: a list below it is refused as a rollback")
			fs.BoolVar(&acceptUnanchored, "accept-unanchored-list", false, "read --root-list with no --root-pin: nothing then weighs who signed it, and the output says so")
			fs.StringVar(&stem, "stem", "", "install the answer to this request only; by default the newest good answer to any request for the key of --boundary on this node")
			fs.BoolVar(&replace, "replace", false, "let the certificate replace an installed one that ends no later or has a higher trust sequence")
			fs.StringVar(&socket, "socket", "", "key@'s admin socket; by default "+keyAdminSocketPrefix+"/<boundary>/admin.sock")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 1 {
				return cli.Usage(errors.New("key install takes the directory of the answers"))
			}
			if a.boundary == "" || !validBoundary(a.boundary) {
				return cli.Usage(errors.New("name the boundary with --boundary"))
			}
			if bundle == "" {
				return cli.Usage(errors.New("--ca-bundle: name the CA bundle that anchors the answers"))
			}
			if rootList != "" && len(pins) == 0 && !acceptUnanchored {
				return cli.Usage(errors.New("--root-list needs --root-pin, the x509_spki_sha256 of a root this host was installed to trust: without one, nothing weighs who signed the list (--accept-unanchored-list reads it anyway)"))
			}
			if rootList == "" && (len(pins) > 0 || acceptUnanchored) {
				return cli.Usage(errors.New("--root-pin and --accept-unanchored-list are for --root-list"))
			}
			if minSequence != 0 && (len(pins) == 0 || minSequence < 1) {
				return cli.Usage(errors.New("--min-sequence is an integer of at least 1, given with --root-pin"))
			}
			if len(pins) > 0 && acceptUnanchored {
				return cli.Usage(errors.New("--accept-unanchored-list is for a list read with no --root-pin"))
			}
			if stem != "" && !handoff.ValidStem(stem) {
				return cli.Usage(errors.New("--stem: 1 to 63 lower-case letters, digits and hyphens, beginning with a letter or a digit"))
			}
			return a.install(ctx, installOptions{stem: stem, answers: positional[0], requests: requests, bundle: bundle, rootList: rootList, pins: pins, minSequence: minSequence, socket: socket, replace: replace}, res)
		},
	}
}

// readSmall reads a regular file of at most maxAnswerFile bytes. The path is opened without following a symbolic link, so
// that a name in a directory that others write to cannot lead to another file, and the file is read through a limit
// of one byte more than the cap, so that a file that grows after the check is refused too.
func readSmall(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: the operator names the file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	b, err := io.ReadAll(io.LimitReader(f, maxAnswerFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAnswerFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), maxAnswerFile)
	}
	return b, nil
}

// installOptions are the inputs of `key install`.
type installOptions struct {
	answers, requests, bundle, rootList string
	pins                                []string
	minSequence                         int64
	socket, stem                        string
	replace                             bool
}

// answered is one request of this node's key that has an answer which passed the checks.
type answered struct {
	entry    int // its place in res.Installed
	stem     string
	chain    [][]byte
	sequence int64
	leaf     *x509.Certificate
	request  *x509.CertificateRequest
}

// sameRequest says that two requests ask for the same subject and the same extensions.
func sameRequest(a, b *x509.CertificateRequest) bool {
	return bytes.Equal(a.RawSubject, b.RawSubject) && slices.EqualFunc(a.Extensions, b.Extensions, func(x, y pkix.Extension) bool {
		return x.Id.Equal(y.Id) && x.Critical == y.Critical && bytes.Equal(x.Value, y.Value)
	})
}

// undecided says that newest cannot be chosen over g: they answer requests that ask different things, or they are two
// certificates of which neither is newer.
func undecided(g, newest *answered) bool {
	if !sameRequest(g.request, newest.request) {
		return true
	}
	return !newest.newerThan(g) && !bytes.Equal(g.chain[0], newest.chain[0])
}

// failed is an answer of this node's key that did not pass.
type failed struct {
	entry int // its place in res.Installed
	cert  []byte
	note  string // what could not be read, when that is why
}

// fromEarlierRound says that the file holds a certificate that parses, starts earlier than leaf and ends no later. It says
// nothing else about it: it only tells what an earlier round left in the folder from a renewal that went wrong. The end
// alone would not: a renewal may be certified for too short a time, and the installed certificate may be handed back.
func fromEarlierRound(file []byte, leaf *x509.Certificate) bool {
	blk, _ := pem.Decode(file)
	if blk == nil {
		return false
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	return err == nil && c.NotBefore.Before(leaf.NotBefore) && !c.NotAfter.After(leaf.NotAfter)
}

// newerThan says that the certificate of a ends later than that of b; between two that end together, the higher trust
// sequence and then the later start is the newer.
func (a *answered) newerThan(b *answered) bool {
	if !a.leaf.NotAfter.Equal(b.leaf.NotAfter) {
		return a.leaf.NotAfter.After(b.leaf.NotAfter)
	}
	if a.sequence != b.sequence {
		return a.sequence > b.sequence
	}
	return a.leaf.NotBefore.After(b.leaf.NotBefore)
}

func (a *app) install(ctx context.Context, o installOptions, res *result) error {
	answers, requests := o.answers, o.requests
	bundleBytes, err := readSmall(o.bundle)
	if err != nil {
		return fmt.Errorf("key install: the CA bundle cannot be read: %w", err)
	}
	var held *handoff.RootList
	var listNotAnchored bool
	if o.rootList != "" {
		list, err := readSmall(o.rootList)
		if err != nil {
			return fmt.Errorf("key install: the root list cannot be read: %w", err)
		}
		jws, err := readSmall(strings.TrimSuffix(o.rootList, filepath.Ext(o.rootList)) + ".jws")
		if err != nil {
			return fmt.Errorf("key install: the signatures of the root list cannot be read: %w", err)
		}
		var checks handoff.RootListChecks
		if held, checks, err = handoff.ReadRootListMin(list, jws, nil, o.pins, o.minSequence, a.now()); err != nil {
			return refused(reasonOf(err), "root-list")
		}
		listNotAnchored = !checks.Anchored
		// The CA bundle goes with the list: one certificate for each root of the list, in its order, each a root certificate for
		// the key the list pins (the root list reference, "The CA bundle"). A bundle that fails it anchors nothing.
		if err := handoff.CheckBundle(bundleBytes, held); err != nil {
			return refused(reasonOf(err), "ca-bundle")
		}
	}
	anchors, bundleSeq, err := handoff.ParseBundle(bundleBytes)
	if err != nil {
		return refused(reasonOf(err), "ca-bundle")
	}

	stems, err := requestStems(requests, o.stem)
	if err != nil {
		return fmt.Errorf("key install: %w", err)
	}
	none := fmt.Errorf("key install: no request of boundary %s in %s (run key request first)", a.boundary, requests)
	if o.stem != "" {
		none = fmt.Errorf("key install: no request %s for the key of boundary %s in %s", o.stem, a.boundary, requests)
	}
	if len(stems) == 0 {
		return none
	}
	// A request belongs here when it is for the key that key@ holds for this boundary on this node. Neither the name of its
	// files nor what it holds names the boundary or the node in a way that can be relied on, and the key does.
	c := a.handoffClient(o.socket)
	prep, err := c.Prepare(ctx, connect.NewRequest(&keyv2alpha1.PrepareRequest{Purpose: handoffPurpose}))
	if err != nil {
		return keyCallError("key install", err)
	}
	var good []*answered
	var bad []failed
	ours, anotherKey, answeredAny := 0, 0, false
	for _, stem := range stems {
		i := len(res.Installed)
		out := installedOut{Stem: stem}
		request, readable := readRequest(requests, stem)
		if readable && !bytes.Equal(request.RawSubjectPublicKeyInfo, prep.Msg.GetSpkiDer()) {
			anotherKey++
			out.Outcome, out.Reasons = "skipped", []string{skipAnotherKey}
			res.Installed = append(res.Installed, out)
			continue
		}
		ans, found, rerr := readAnswer(answers, stem)
		if !found {
			if readable {
				ours++
				out.Outcome = "no-answer"
			} else {
				out.Outcome, out.Reasons = "skipped", []string{skipUnreadable}
			}
			res.Installed = append(res.Installed, out)
			continue
		}
		ours++
		answeredAny = true
		// An answer that cannot be read is refused like one that fails a check, and the others are still looked at.
		if rerr != nil {
			out.Outcome, out.Reasons = "refused", []string{handoff.CodeMalformed}
			bad = append(bad, failed{entry: i, cert: ans.certFile, note: rerr.Error()})
			res.Installed = append(res.Installed, out)
			continue
		}
		// With no request to check it against, the answer is refused as it is: nothing says what was asked.
		if !readable {
			out.Outcome, out.Reasons = "refused", []string{handoff.CodeMalformed}
			bad = append(bad, failed{entry: i, cert: ans.certFile})
			res.Installed = append(res.Installed, out)
			continue
		}
		chain, seq, notRun, err := a.checkAnswer(stem, requests, ans, anchors, bundleSeq, held, listNotAnchored)
		out.NotRun = notRun
		if listNotAnchored {
			out.NotRun = append(out.NotRun, "root_list_signers")
		}
		var cr *handoff.CertifierRefused
		var leaf *x509.Certificate
		if err == nil {
			leaf, err = x509.ParseCertificate(chain[0])
		}
		switch {
		case errors.As(err, &cr):
			out.Outcome, out.Reasons = "refused", cr.Reasons
			bad = append(bad, failed{entry: i, cert: ans.certFile})
		case err != nil:
			out.Outcome, out.Reasons = "refused", []string{reasonOf(err)}
			bad = append(bad, failed{entry: i, cert: ans.certFile})
		default:
			good = append(good, &answered{entry: i, stem: stem, chain: chain, sequence: seq, leaf: leaf, request: request})
		}
		res.Installed = append(res.Installed, out)
	}
	if ours == 0 {
		if anotherKey == len(stems) {
			return fmt.Errorf("key install: %d request(s) in %s, all for another key than the one key@ holds for boundary %s on this node", anotherKey, requests, a.boundary)
		}
		return none
	}
	var newest *answered
	for _, g := range good {
		if newest == nil || g.newerThan(newest) {
			newest = g
		}
	}
	var choose []string
	if slices.ContainsFunc(good, func(g *answered) bool { return undecided(g, newest) }) {
		for _, g := range good {
			choose = append(choose, g.stem)
			res.Installed[g.entry].Outcome, res.Installed[g.entry].Reasons = "skipped", []string{skipChooseStem}
		}
		newest = nil
	}
	for _, g := range good {
		if newest != nil && g != newest {
			res.Installed[g.entry].Outcome, res.Installed[g.entry].Reasons = "skipped", []string{skipOlderAnswer}
		}
	}
	var refusals, notes []string
	for _, b := range bad {
		e := &res.Installed[b.entry]
		// Only its own certificate says that a failed answer is what an earlier round left in the folder. Any other fails the
		// command: a renewal that went wrong is not passed over.
		if newest != nil && fromEarlierRound(b.cert, newest.leaf) {
			e.Outcome, e.Reasons = "skipped", append([]string{skipOlderCertificate}, e.Reasons...)
			continue
		}
		refusals = append(refusals, e.Reasons...)
		if b.note != "" {
			notes = append(notes, b.note)
		}
	}
	if choose != nil {
		notes = append(notes, "more than one answer passes and none can be chosen: name one with --stem ("+strings.Join(choose, ", ")+")")
		refusals = append(refusals, skipChooseStem)
	}
	if newest != nil {
		ir, err := c.Install(ctx, connect.NewRequest(&keyv2alpha1.InstallRequest{Purpose: handoffPurpose, Chain: newest.chain, TrustSequence: newest.sequence, Replace: o.replace}))
		if err != nil {
			return keyCallError("key install", err)
		}
		res.Installed[newest.entry].Outcome = "installed"
		if ir.Msg.GetAlready() {
			res.Installed[newest.entry].Outcome = "already-installed"
		}
	}
	lines := make([]string, 0, len(res.Installed))
	for _, out := range res.Installed {
		line := out.Stem + ": " + out.Outcome
		if out.Outcome == "no-answer" {
			line += " in " + answers
		}
		if len(out.Reasons) > 0 {
			line += " (" + strings.Join(out.Reasons, ", ") + ")"
		}
		if len(out.NotRun) > 0 {
			line += "; not run: " + strings.Join(out.NotRun, ", ")
		}
		lines = append(lines, line)
	}
	// The lines say which answer failed and which certificate was installed, so a failing command prints them too.
	res.Text, res.TextWithError = strings.Join(lines, "\n"), true
	if len(notes) > 0 {
		return &refusal{error: fmt.Errorf("key install: %s: %w", strings.Join(notes, "; "), cli.Refused(refusals...)), reasons: refusals}
	}
	if len(refusals) > 0 {
		return refused(refusals...)
	}
	if !answeredAny {
		return errors.New("key install: no answer in " + answers)
	}
	return nil
}

// readRequest is the request of a stem, and false when the file cannot be read as one. It proves nothing about the
// request: checkAnswer runs the contract's checks on it before anything is installed.
func readRequest(dir, stem string) (*x509.CertificateRequest, bool) {
	b, err := readSmall(filepath.Join(dir, stem+".csr.pem"))
	if err != nil {
		return nil, false
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, false
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	return csr, err == nil
}

// answerFiles are the files of an answer as read.
type answerFiles struct {
	certName   string
	certFile   []byte
	resultFile []byte
}

// readAnswer reads the files of the answer to a stem: the certificate, and the result file when there is one. It says
// whether there is an answer at all; with an error it still returns the file it could read.
func readAnswer(dir, stem string) (*answerFiles, bool, error) {
	a := &answerFiles{certName: stem + ".cert.pem"}
	cf, cerr := readSmall(filepath.Join(dir, a.certName))
	rf, rerr := readSmall(filepath.Join(dir, stem+".result.json"))
	a.certFile, a.resultFile = cf, rf
	// A file that is not there is not part of the answer; a file that cannot be read is a failure, not an absence: a
	// result file that is unreadable must not turn an answer into one on the floor, which has no result file to check.
	if errors.Is(cerr, fs.ErrNotExist) && errors.Is(rerr, fs.ErrNotExist) {
		return a, false, nil
	}
	if cerr != nil && !errors.Is(cerr, fs.ErrNotExist) {
		return a, true, fmt.Errorf("%s.cert.pem cannot be read: %w", stem, cerr)
	}
	if rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		return a, true, fmt.Errorf("%s.result.json cannot be read: %w", stem, rerr)
	}
	return a, true, nil
}

// checkAnswer reads the request this node made and runs the requester's checks on the answer. It returns the chain to
// install and the trust sequence the answer named, or the refusal.
func (a *app) checkAnswer(stem, requests string, ans *answerFiles, anchors []*x509.Certificate, bundleSeq int64, held *handoff.RootList, unanchored bool) ([][]byte, int64, []string, error) {
	csrPEM, err := readSmall(filepath.Join(requests, stem+".csr.pem"))
	if err != nil {
		return nil, 0, nil, &handoff.Refusal{Code: handoff.CodeMalformed, At: "request"}
	}
	proofJSON, err := readSmall(filepath.Join(requests, stem+".proof.json"))
	if err != nil {
		return nil, 0, nil, &handoff.Refusal{Code: handoff.CodeMalformed, At: "proof"}
	}
	_, proof, err := handoff.CheckRequest(csrPEM, proofJSON)
	if err != nil {
		return nil, 0, nil, err
	}
	if ans.certFile == nil {
		// A refused answer has a result file and no certificate: its reasons are the certifier's.
		if ans.resultFile != nil {
			if r, perr := handoff.ParseResult(ans.resultFile); perr == nil && !r.Issued {
				return nil, 0, nil, &handoff.CertifierRefused{Reasons: r.Reasons}
			}
		}
		return nil, 0, nil, &handoff.Refusal{Code: handoff.CodeMalformed, At: "certificate"}
	}
	blk, _ := pem.Decode(csrPEM)
	v, err := handoff.CheckX509(handoff.X509Answer{
		Request: blk.Bytes, Proof: proof, CertName: ans.certName, CertFile: ans.certFile, ResultFile: ans.resultFile,
		Anchors: anchors, BundleSequence: bundleSeq, RootList: held, ListUnanchored: unanchored, Now: a.now(),
	})
	if err != nil {
		return nil, 0, nil, err
	}
	// The chain ends at the root that issued it, so that the key set's x5c does (REQ-PKI-034).
	return [][]byte{v.CertDER, v.RootDER}, v.TrustSequence, v.NotRun, nil
}

// requestStems lists the stems of the requests in dir, or only the one that is asked for. Which of them are for this
// node's key is decided by what they hold.
func requestStems(dir, only string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		stem, ok := strings.CutSuffix(e.Name(), ".csr.pem")
		if !ok || e.IsDir() || !handoff.ValidStem(stem) || (only != "" && stem != only) {
			continue
		}
		out = append(out, stem)
	}
	sort.Strings(out)
	return out, nil
}

// reasonOf is the contract's code of a refusal of the kit, or malformed.
func reasonOf(err error) string {
	var r *handoff.Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return handoff.CodeMalformed
}
