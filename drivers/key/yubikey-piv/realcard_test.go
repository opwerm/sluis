//go:build atoom_card && sluis_test && linux

package main

// The test against a REAL YubiKey. It builds only with the tags atoom_card and sluis_test, and skips unless SLUIS_YUBIKEY_SERIAL names the
// card and SLUIS_YUBIKEY_READER its reader (realcard_gate_test.go). Every command of the test names that reader, so no other card is
// connected to. .github/workflows/hardware.yaml runs it on an external test board; docs/contributing/tools.md, "Hardware tokens", says
// how to start that run and what the card must be.
//
// THE CARD MUST BE A TEST CARD. The test makes keys in the slots 9a, 9c, 9d and 82 to 88, every slot of the card driver, and leaves them
// there: the next run adopts them. It needs the factory PIN, the factory management key and firmware 5.7 or later. Before it writes, it
// checks that the card has the serial it was given, that the card has all three PIN attempts, and that the factory PIN opens it; the PIN is
// sent once, so a card with another PIN loses one attempt and nothing else. It never changes a PIN, a PUK or a management key, never
// touches the attestation slot f9 and never resets the PIV application.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"

	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/rpc"
)

const (
	factoryPIN     = "123456"
	factoryRetries = 3
	realCardNode   = "test-node"
)

// asOrdinaryUser lets the uid of the test process stand for key@ on the key socket and for the administrator on the admin socket.
func asOrdinaryUser(t *testing.T) {
	t.Helper()
	self := uint32(os.Getuid()) //nolint:gosec // a uid is non-negative
	oldServer, oldAdmin := keyServerFn, adminAllowed
	keyServerFn = func(boundary, socket string) rpc.ServerConfig {
		return rpc.WithNameResolver(keyServerConfig(boundary, socket), func(uid uint32) (string, uint32, bool) { return owner(), 0, uid == self })
	}
	adminAllowed = func(uid uint32) bool { return uid == self }
	t.Cleanup(func() { keyServerFn, adminAllowed = oldServer, oldAdmin })
	replaceHarden(t, noHarden)
}

// journal is what the driver writes, readable while it runs.
type journal struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (j *journal) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.Write(p)
}

func (j *journal) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.String()
}

// cardDriver is a driver that serves the real card.
type cardDriver struct {
	key   keyv1alpha1connect.KeyStoreServiceClient
	admin keyv1alpha1connect.UnlockServiceClient
	stop  func()
}

// serveCard starts `yubikey-piv serve` for the card and waits for both sockets.
func serveCard(t *testing.T, environment, serial, reader string) cardDriver {
	t.Helper()
	base := t.TempDir()
	socket, adminSocket := filepath.Join(base, "k.sock"), filepath.Join(base, "a.sock")
	args := append([]string{"serve", "--environment", environment, "--reader", reader, "--serial", serial, "--node", realCardNode,
		"--socket", socket, "--admin-socket", adminSocket}, pinFlags(t)...)
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	log := &journal{}
	exit := make(chan int, 1)
	go func() {
		exit <- cli.Run(ctx, "yubikey-piv", cli.Commands{Serve: serve, Check: check}, flags, args, &out, log)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case code := <-exit:
				if code != cli.ExitOK {
					t.Errorf("the driver ended with exit %d", code)
				}
			case <-time.After(30 * time.Second):
				t.Error("the driver did not stop")
			}
			if t.Failed() {
				t.Logf("the journal of the driver:\n%s", log)
			}
		})
	}
	t.Cleanup(stop)
	for _, path := range []string{socket, adminSocket} {
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
				break
			}
			select {
			case code := <-exit:
				exit <- code
				t.Fatalf("the driver did not start: exit %d", code)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatal("the driver opened no socket")
			}
		}
	}
	hc, url := rpc.Dial(socket)
	ac, adminURL := rpc.Dial(adminSocket)
	return cardDriver{
		key:   keyv1alpha1connect.NewKeyStoreServiceClient(hc, url, rpc.ClientOptions()...),
		admin: keyv1alpha1connect.NewUnlockServiceClient(ac, adminURL, rpc.ClientOptions()...),
		stop:  stop,
	}
}

// unlock proves that this is a card in factory state and delivers the factory PIN, once: a driver that is locked and a card with all its
// attempts, or the PIN is not sent.
func (d cardDriver) unlock(t *testing.T) {
	t.Helper()
	st, err := d.admin.Status(t.Context(), connect.NewRequest(&keyv1alpha1.StatusRequest{}))
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !st.Msg.GetLocked() || st.Msg.GetNode() != realCardNode {
		t.Fatalf("the driver did not start locked for its node: %v", st.Msg)
	}
	if st.Msg.GetPinRetries() != factoryRetries {
		t.Fatalf("the card has %d PIN attempts left, not %d: it is not a test card in factory state, and no PIN was sent", st.Msg.GetPinRetries(), factoryRetries)
	}
	if _, err := d.admin.Unlock(t.Context(), connect.NewRequest(&keyv1alpha1.UnlockRequest{Pin: []byte(factoryPIN)})); err != nil {
		t.Fatalf("the factory PIN does not unlock the card, and it is not sent again: this is not a test card in factory state: %v", err)
	}
}

func hasOperation(d purpose.Declaration, op purpose.Operation) bool {
	for _, o := range d.Operations {
		if o == op {
			return true
		}
	}
	return false
}

// digest is the digest of a fixed text that the algorithm signs.
func digest(algorithm string) []byte {
	text := []byte("sluis: the test against a real card")
	if algorithm == "ES384" {
		d := sha512.Sum384(text)
		return d[:]
	}
	d := sha256.Sum256(text)
	return d[:]
}

func (d cardDriver) sign(ctx context.Context, p purpose.Declaration) ([]byte, error) {
	res, err := d.key.Sign(ctx, connect.NewRequest(&keyv1alpha1.SignRequest{Purpose: p.Name, Algorithm: p.Algorithm, Digest: digest(p.Algorithm)}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetSignatureDer(), nil
}

// use makes the card use the key of a purpose, and checks the answer with the public key outside the driver.
func (d cardDriver) use(t *testing.T, p purpose.Declaration, spki []byte) {
	t.Helper()
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatalf("%s: the public key: %v", p.Name, err)
	}
	if hasOperation(p, purpose.Agree) {
		card, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			t.Fatalf("%s: the key is a %T", p.Name, pub)
		}
		cardKey, err := card.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		peer, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		want, err := peer.ECDH(cardKey)
		if err != nil {
			t.Fatal(err)
		}
		got, err := d.key.Ecdh(t.Context(), connect.NewRequest(&keyv1alpha1.EcdhRequest{Purpose: p.Name, PeerPublic: peer.PublicKey().Bytes()}))
		if err != nil {
			t.Fatalf("%s: agree: %v", p.Name, err)
		}
		if !bytes.Equal(got.Msg.GetSharedSecret(), want) {
			t.Fatalf("%s: the card and the peer have different secrets", p.Name)
		}
		return
	}
	sig, err := d.sign(t.Context(), p)
	if p.Name == pinrelease.PurposePinRelease {
		// The key of the PIN release signs the driver's own texts and nothing for a caller.
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("%s signed for a caller, or failed another way: %v", p.Name, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("%s: sign: %v", p.Name, err)
	}
	good := false
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		good = ecdsa.VerifyASN1(k, digest(p.Algorithm), sig)
	case *rsa.PublicKey:
		good = rsa.VerifyPKCS1v15(k, crypto.SHA256, digest(p.Algorithm), sig) == nil
	}
	if !good {
		t.Fatalf("%s: the signature does not verify with the key of the slot", p.Name)
	}
}

func wantLocked(t *testing.T, err error) {
	t.Helper()
	if reason, _ := refusal.Reason(err); connect.CodeOf(err) != connect.CodeFailedPrecondition || reason != "locked" {
		t.Fatalf("a locked driver did not refuse as locked: %v", err)
	}
}

// checkCard runs `yubikey-piv check`. A command sets the default logger to its own output, so the one of a driver that serves is put back.
func checkCard(t *testing.T, serial, reader string) (code int, stderr string) {
	t.Helper()
	old := slog.Default()
	defer slog.SetDefault(old)
	code, _, stderr = run(t, "check", "--environment", staging, "--reader", reader, "--serial", serial)
	return code, stderr
}

func TestRealCard(t *testing.T) {
	number, reader, refused := realCardSerial(os.Getenv)
	if refused != "" {
		t.Fatal(refused)
	}
	if number == 0 {
		t.Skip("SLUIS_YUBIKEY_SERIAL is not set: no real card is named")
	}
	asOrdinaryUser(t)
	serial, other := strconv.FormatUint(uint64(number), 10), strconv.FormatUint(uint64(number)-1, 10)

	// The card of the named reader is checked first, before anything else is asked of it and long before a PIN. The refusal of
	// another serial names the serial of that card, so its output is not printed; the refusal of a reader that is not there lists
	// the names the card service sees, which is how a wrong name is put right.
	t.Log("check accepts the card of the named reader, and another serial than the card's is refused")
	if code, stderr := checkCard(t, serial, reader); code != cli.ExitOK {
		if strings.Contains(stderr, "has another serial") {
			t.Fatalf("check: exit %d; the card in the named reader has another serial than the test card, and no PIN was sent", code)
		}
		t.Fatalf("check: exit %d; %s", code, stderr)
	}
	if number > 1 {
		// The output names both serials, so it is not printed.
		if code, stderr := checkCard(t, other, reader); code == cli.ExitOK || !strings.Contains(stderr, "has another serial") {
			t.Fatalf("check for another card: exit %d, and not the refusal of another serial", code)
		}
	}

	t.Log("development: the keys are made on the card, or adopted from an earlier run, and used")
	d := serveCard(t, development, serial, reader)
	d.unlock(t)
	plan := pinrelease.CardPurposes()
	keys := map[string][]byte{}
	var signer purpose.Declaration
	// Making an RSA key takes the card many seconds: more time than a call gets by itself.
	making, done := context.WithTimeout(t.Context(), 5*time.Minute)
	defer done()
	for _, p := range plan {
		res, err := d.key.Ensure(making, connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: p.Name, Algorithm: p.Algorithm}))
		if err != nil {
			t.Fatalf("%s: ensure: %v", p.Name, err)
		}
		t.Logf("slot %s, %s, %s: made now: %t", p.Slot, p.Name, p.Algorithm, res.Msg.GetCreated())
		keys[p.Name] = res.Msg.GetSpkiDer()
		d.use(t, p, keys[p.Name])
		if p.Name == "token-signing" {
			signer = p
		}
	}
	if signer.Name == "" {
		t.Fatal("the plan has no token-signing key")
	}

	t.Log("a second user of the card is refused as busy while the driver holds it")
	if code, stderr := checkCard(t, serial, reader); code == cli.ExitOK || !strings.Contains(stderr, "in use by another process") {
		t.Fatalf("check beside a driver: exit %d; %s", code, stderr)
	}
	d.use(t, signer, keys[signer.Name])

	d.stop()

	t.Log("staging: a new driver starts locked, adopts every key and signs after the unlock")
	d = serveCard(t, staging, serial, reader)
	for _, p := range plan {
		res, err := d.key.PublicKey(t.Context(), connect.NewRequest(&keyv1alpha1.PublicKeyRequest{Purpose: p.Name}))
		if err != nil {
			t.Fatalf("%s: not adopted: %v", p.Name, err)
		}
		if !bytes.Equal(res.Msg.GetSpkiDer(), keys[p.Name]) {
			t.Fatalf("%s: another key than the one that was made", p.Name)
		}
	}
	_, err := d.sign(t.Context(), signer)
	wantLocked(t, err)
	d.unlock(t)
	d.use(t, signer, keys[signer.Name])
	d.stop()
}
