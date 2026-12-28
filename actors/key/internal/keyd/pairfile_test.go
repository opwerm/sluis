//go:build sluis_test

package keyd

// The file of the ML-KEM-1024 half of a node's pair (ADR 0101; pairfile.go). The keys are made by each test and protect
// nothing.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"sluis.id/actors/key/internal/wrap"
)

// pairPath is the pair file of a started node.
func pairPath(n *node) string {
	return filepath.Join(n.srv.cfg.StateDir, pairFileName(n.srv.wrappingID))
}

func readFileT(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a file of the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// writeFileT replaces the file with a new one of the mode, whatever the umask is.
func writeFileT(t *testing.T, path string, b []byte, mode os.FileMode) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// restarted starts another key@ on the node's driver and state, with the KeyPlan as it is.
func (n *node) restarted() *node {
	n.e.t.Helper()
	n.stop()
	return n.e.startedNode(nodeOpts{name: n.srv.cfg.Node, driver: n.driver, stateDir: n.srv.cfg.StateDir, unlisted: true})
}

// startError is the error of the start of another key@ on the node's driver and state.
func (n *node) startError() error {
	n.e.t.Helper()
	again := n.e.newNode(nodeOpts{name: n.srv.cfg.Node, driver: n.driver, stateDir: n.srv.cfg.StateDir, unlisted: true})
	return again.srv.Init(context.Background())
}

func TestThePairFileIsMadeOnceAndReadAgain(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.newNode(nodeOpts{unlisted: true})
	n.driver.wrappingSPKI() // the key store has the key of the P-384 half already

	// The check makes nothing, before the key store has a key and after.
	var out bytes.Buffer
	n.srv.cfg.Out = &out
	check := func() string {
		t.Helper()
		out.Reset()
		_ = n.srv.Check(context.Background())
		return out.String()
	}
	fresh := e.newNode(nodeOpts{unlisted: true})
	fresh.srv.cfg.Out = &out
	_ = fresh.srv.Check(context.Background())
	if got := out.String(); !strings.Contains(got, "wrapping key id: none yet\n") || !strings.Contains(got, "pair: none yet\n") {
		t.Errorf("check of a node with no key:\n%s", got)
	}
	if got := check(); !strings.Contains(got, "pair: none yet\n") || strings.Contains(got, "pair label") {
		t.Errorf("check before the first start:\n%s", got)
	}
	if names, err := os.ReadDir(n.srv.cfg.StateDir); err != nil || len(names) != 0 {
		t.Fatalf("the check wrote into the state directory: %v, %v", names, err)
	}

	// The serving process makes it before its first call to store@: a store@ that is down does not stop that.
	e.store.mu.Lock()
	e.store.failKind = "key-certificate"
	e.store.mu.Unlock()
	if err := n.srv.Init(context.Background()); err == nil {
		t.Fatal("Init succeeded with store@ down")
	}
	e.store.mu.Lock()
	e.store.failKind = ""
	e.store.mu.Unlock()
	path := filepath.Join(n.srv.cfg.StateDir, pairFileName(n.driver.wrappingID()))
	made := readFileT(t, path)
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode() != 0o600 {
		t.Fatalf("the pair file: %v, %v", fi.Mode(), err)
	}
	names, err := os.ReadDir(n.srv.cfg.StateDir)
	if err != nil || len(names) != 1 {
		t.Fatalf("the state directory holds %v (%v), want the pair file alone", names, err)
	}

	// A temporary file that a crash left is not read and does no harm.
	writeFileT(t, path+".123", []byte("half"), 0o600)
	a := e.startedNode(nodeOpts{driver: n.driver, stateDir: n.srv.cfg.StateDir})
	label := a.srv.pairLabel
	lines := strings.Split(string(made), "\n")
	if len(lines) != 5 || lines[0] != "sluis key pair v1" || lines[1] != a.srv.wrappingID || lines[3] != label || lines[4] != "" {
		t.Fatalf("the file has %d lines; the header, thumbprint or label is not the one of this node", len(lines))
	}
	if seed, err := base64.StdEncoding.DecodeString(lines[2]); err != nil || len(seed) != wrap.PairSeedSize {
		t.Fatalf("the seed line: %d bytes, %v", len(seed), err)
	}
	b := a.restarted()
	if b.srv.pairLabel != label || !bytes.Equal(readFileT(t, path), made) {
		t.Fatal("a restart made another pair")
	}
	if got := check(); !strings.Contains(got, "pair label: "+label+"\n") || !strings.Contains(got, "pair listed: true\n") ||
		!strings.Contains(got, "pair public key: "+base64.RawURLEncoding.EncodeToString(b.srv.pair.Public().Bytes())+"\n") {
		t.Errorf("check after the start:\n%s", got)
	}
}

func TestTwoStartsAtOnceMakeOnePair(t *testing.T) {
	dir := shortDir(t)
	k, id := p384Half(t)
	point, agree := k.PublicKey(), wrap.SoftwareAgree(k)
	var wg sync.WaitGroup
	labels := make(chan string, 16)
	start := make(chan struct{})
	for range cap(labels) {
		wg.Go(func() {
			<-start
			if err := makePair(dir, id, point, agree); err != nil {
				t.Error(err)
				return
			}
			p, err := readPair(dir, id, point, agree, os.Getuid())
			if err != nil {
				t.Error(err)
				return
			}
			labels <- p.Public().Label()
		})
	}
	close(start)
	wg.Wait()
	close(labels)
	seen := map[string]int{}
	for l := range labels {
		seen[l]++
	}
	if len(seen) != 1 {
		t.Fatalf("%d pairs: %v", len(seen), seen)
	}
	if names, err := os.ReadDir(dir); err != nil || len(names) != 1 {
		t.Fatalf("the directory holds %v (%v)", names, err)
	}
	// Making it again, as the second of two processes does after the first, never replaces the file.
	path := filepath.Join(dir, pairFileName(id))
	first := readFileT(t, path)
	if err := makePair(dir, id, point, agree); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readFileT(t, path), first) {
		t.Fatal("an existing pair file was replaced")
	}
}

// p384Half is a new P-384 key and its thumbprint, by which a pair file names it.
func p384Half(t *testing.T) (*ecdh.PrivateKey, string) {
	t.Helper()
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	id, err := spkiThumbprint(spki)
	if err != nil {
		t.Fatal(err)
	}
	return k, id
}

// otherPairFile is the content of a good pair file of another wrapping key.
func otherPairFile(t *testing.T) (thumb string, content []byte) {
	t.Helper()
	k, id := p384Half(t)
	seed := make([]byte, wrap.PairSeedSize)
	_, _ = rand.Read(seed)
	p, err := wrap.NewPairPrivate(seed, k.PublicKey(), wrap.SoftwareAgree(k))
	if err != nil {
		t.Fatal(err)
	}
	return id, pairText(id, seed, p.Public().Label())
}

func TestAPairFileThatIsNotAsWrittenStopsTheStart(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	n.stop()
	path := pairPath(n)
	good := readFileT(t, path)
	lines := strings.Split(string(good), "\n")
	with := func(i int, s string) []byte {
		l := append([]string(nil), lines...)
		l[i] = s
		return []byte(strings.Join(l, "\n"))
	}
	seed, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil {
		t.Fatal(err)
	}
	seed[0] ^= 1
	_, other := otherPairFile(t)
	_, otherLabel := pairFor(t, vectorOwn, n.srv.keys[wrappingPurpose].spki)
	cases := map[string]struct {
		content []byte
		want    string
	}{
		"empty":                   {nil, "is damaged"},
		"another version":         {with(0, "sluis key pair v2"), "is damaged"},
		"no thumbprint":           {with(1, "x"), "is damaged"},
		"another wrapping key":    {other, "is of another wrapping key"},
		"a changed seed":          {with(2, base64.StdEncoding.EncodeToString(seed)), "is damaged"},
		"a short seed":            {with(2, base64.StdEncoding.EncodeToString(seed[:63])), "is damaged"},
		"a seed that is no text":  {with(2, strings.Repeat("!", len(lines[2]))), "is damaged"},
		"another spelling":        {with(2, lines[2][:40]+"\r"+lines[2][40:]), "is damaged"},
		"a carriage return":       {[]byte(strings.ReplaceAll(string(good), "\n", "\r\n")), "is damaged"},
		"another label":           {with(3, otherLabel), "is damaged"},
		"no newline at the end":   {good[:len(good)-1], "is damaged"},
		"a line after the end":    {append(bytes.Clone(good), "\n"...), "is damaged"},
		"too large for the bound": {append(bytes.Clone(good), bytes.Repeat([]byte("a"), pairFileMax)...), "is larger than"},
	}
	refused := func(t *testing.T, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), want) ||
			!strings.Contains(err.Error(), "makes no new pair in its place") || !strings.Contains(err.Error(), "remove it") {
			t.Fatalf("got %v, want a refusal that says %q", err, want)
		}
		if strings.Contains(err.Error(), lines[2]) {
			t.Fatal("the error quotes the seed")
		}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			writeFileT(t, path, c.content, 0o600)
			refused(t, n.startError(), c.want)
			if !bytes.Equal(readFileT(t, path), c.content) {
				t.Fatal("the file was replaced")
			}
		})
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o400, 0o700, 0o660} {
		writeFileT(t, path, good, mode)
		refused(t, n.startError(), "does not have the mode 0600")
	}
	t.Run("a link", func(t *testing.T) {
		writeFileT(t, path+".real", good, 0o600)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path+".real", path); err != nil {
			t.Fatal(err)
		}
		refused(t, n.startError(), "is a link")
		// A link to nothing is not "no file": nothing is made in its place.
		if err := os.Remove(path + ".real"); err != nil {
			t.Fatal(err)
		}
		refused(t, n.startError(), "is a link")
	})
	t.Run("a directory", func(t *testing.T) {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		refused(t, n.startError(), "is not a regular file")
	})
	t.Run("another owner", func(t *testing.T) {
		// A test cannot give a file away, so the reader is asked for another user than the file's.
		writeFileT(t, path, good, 0o600)
		_, err := readPair(n.srv.cfg.StateDir, n.srv.wrappingID, n.srv.wrappingPub, n.srv.agree, os.Getuid()+1)
		refused(t, err, "is not owned by key@'s user")
	})
	t.Run("check says the same and makes nothing", func(t *testing.T) {
		writeFileT(t, path, cases["another label"].content, 0o600)
		again := e.newNode(nodeOpts{driver: n.driver, stateDir: n.srv.cfg.StateDir, unlisted: true})
		var out bytes.Buffer
		again.srv.cfg.Out = &out
		refused(t, again.srv.Check(context.Background()), "is damaged")
		if got := out.String(); !strings.Contains(got, "wrapping key id: ") || strings.Contains(got, "pair") {
			t.Errorf("check:\n%s", got)
		}
	})
}

func TestTheFileOfAnotherCardAndAnOlderCopy(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	n.stop()
	path, label := pairPath(n), n.srv.pairLabel
	first := readFileT(t, path)

	// The file of another P-384 key beside it is not this node's and stays.
	thumb, other := otherPairFile(t)
	beside := filepath.Join(n.srv.cfg.StateDir, pairFileName(thumb))
	writeFileT(t, beside, other, 0o600)
	a := n.restarted()
	if a.srv.pairLabel != label || !bytes.Equal(readFileT(t, beside), other) {
		t.Fatal("the file of another key changed the pair, or was changed")
	}
	a.stop()

	// The file is gone: a new pair. The older copy put back is the older pair again.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	b := n.restarted()
	if b.srv.pairLabel == label {
		t.Fatal("a lost file gave the same pair")
	}
	b.stop()
	writeFileT(t, path, first, 0o600)
	if c := n.restarted(); c.srv.pairLabel != label {
		t.Fatal("the older copy is not the older pair")
	}
}

func TestAMissingPairFileIsToldFromADamagedOne(t *testing.T) {
	k, id := p384Half(t)
	if _, err := readPair(shortDir(t), id, k.PublicKey(), nil, os.Getuid()); !errors.Is(err, errNoPair) {
		t.Fatalf("got %v", err)
	}
}
