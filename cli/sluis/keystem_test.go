//go:build sluis_test

package main

import (
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sluis.id/kits/go/handoff"
)

// hostApp is a test app on a host with this name.
func hostApp(t *testing.T, host string) *testApp {
	t.Helper()
	ta := newTestApp(t)
	ta.hostname = func() (string, error) { return host, nil }
	return ta
}

// newRequest runs `key request` for a boundary, with no --stem unless extra gives one, and returns the stem it used.
func newRequest(t *testing.T, ta *testApp, sock, boundary, dir string, extra ...string) string {
	t.Helper()
	args := append([]string{"key", "request", "--boundary", boundary, "--socket", sock, "--out", dir, "--output", "json"}, reqNames...)
	if code := ta.do(append(args, extra...)...); code != 0 {
		t.Fatalf("key request: exit %d; %s", code, ta.err.String())
	}
	return ta.object(t)["requests"].([]any)[0].(map[string]any)["stem"].(string)
}

// answerTo lays out the answer to the request of a stem, valid from nb, as the certifier names it.
func answerTo(t *testing.T, root *caRoot, reqDir, ansDir, stem string, nb time.Time, mutate func(map[string]any)) {
	t.Helper()
	na := handoff.CertificateExpiry(nb)
	csrPEM := mustReadFile(t, filepath.Join(reqDir, stem+".csr.pem"))
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issueFor(t, root, csrPEM, nb, na)})
	writeFile(t, filepath.Join(ansDir, stem+".cert.pem"), certPEM)
	blk, _ := pem.Decode(csrPEM)
	m := map[string]any{
		"handoff": 1, "type": "x509-intermediate", "request_sha256": handoff.RequestDigest(blk.Bytes), "outcome": "issued",
		"artifacts":  []map[string]string{{"name": stem + ".cert.pem", "sha256": fileDigest(certPEM)}},
		"valid_from": nb.UTC().Format("2006-01-02T15:04:05Z"), "valid_until": na.UTC().Format("2006-01-02T15:04:05Z"),
		"issuer": rootPin(root), "trust_sequence": 7,
	}
	if mutate != nil {
		mutate(m)
	}
	b, _ := json.Marshal(m)
	writeFile(t, filepath.Join(ansDir, stem+".result.json"), b)
}

// written sets the time of a request file: what `key install` decides must not depend on it.
func written(t *testing.T, dir, stem string, ago time.Duration) {
	t.Helper()
	at := time.Now().Add(-ago)
	if err := os.Chtimes(filepath.Join(dir, stem+".csr.pem"), at, at); err != nil {
		t.Fatal(err)
	}
}

type stemRun struct {
	req, ans, bundle string
	root             *caRoot
}

func newStemRun(t *testing.T) *stemRun {
	t.Helper()
	r := &stemRun{req: t.TempDir(), ans: t.TempDir(), root: mustCA(t), bundle: filepath.Join(t.TempDir(), "ca-bundle.pem")}
	writeFile(t, r.bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.root.der}))
	return r
}

// install runs `key install` and returns the exit code and "outcome reason reason" of each stem.
func (r *stemRun) install(t *testing.T, ta *testApp, sock, boundary string, extra ...string) (int, map[string]string) {
	t.Helper()
	args := []string{"key", "install", r.ans, "--boundary", boundary, "--socket", sock, "--requests", r.req, "--ca-bundle", r.bundle, "--output", "json"}
	code := ta.do(append(args, extra...)...)
	got := map[string]string{}
	list, _ := ta.object(t)["installed"].([]any)
	for _, e := range list {
		m := e.(map[string]any)
		s, _ := m["outcome"].(string)
		reasons, _ := m["reasons"].([]any)
		for _, why := range reasons {
			s += " " + why.(string)
		}
		got[m["stem"].(string)] = s
	}
	return code, got
}

// verifies: REQ-PKI-067
// A request is named by its boundary, its host and the first digits of its own SHA-256, so that a second request, of a
// renewal or of another node, never takes the name of an earlier one.
func TestKeyRequestNamesEveryRequestForItself(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := hostApp(t, "Node_B.example")
	dir := t.TempDir()
	first := newRequest(t, ta, sock, "dev", dir)
	blk, _ := pem.Decode(mustReadFile(t, filepath.Join(dir, first+".csr.pem")))
	if want := "dev-node-b-example-" + handoff.RequestDigest(blk.Bytes)[:8]; first != want {
		t.Fatalf("stem %q, want %q", first, want)
	}
	if second := newRequest(t, ta, sock, "dev", dir); second == first {
		t.Fatalf("two requests under one name %q", first)
	}
	for _, e := range []string{first + ".csr.pem", first + ".proof.json"} {
		if _, err := os.Stat(filepath.Join(dir, e)); err != nil {
			t.Error(err)
		}
	}
}

// verifies: REQ-PKI-067
// A name given with --stem is used as it is and replaced only with --replace; a name that does not fit the contract, given
// or made from a long host name, is a usage error before key@ is asked for anything.
func TestKeyRequestStemByHandAndTooLong(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := hostApp(t, "node-a")
	dir := t.TempDir()
	if stem := newRequest(t, ta, sock, "dev", dir, "--stem", "my-request"); stem != "my-request" {
		t.Fatalf("stem %q", stem)
	}
	args := append([]string{"key", "request", "--boundary", "dev", "--socket", sock, "--out", dir, "--stem", "my-request"}, reqNames...)
	if code := ta.do(args...); code != 1 {
		t.Errorf("the same stem again: exit %d", code)
	}
	if code := ta.do(append(args, "--replace")...); code != 0 {
		t.Errorf("--replace: exit %d; %s", code, ta.err.String())
	}
	nowhere := filepath.Join(t.TempDir(), "no.sock")
	for name, c := range map[string]struct{ host, stem string }{
		"a long host name": {strings.Repeat("h", 51), ""},
		"no host name":     {"", ""},
		"a bad stem":       {"node-a", "Not_A_Stem"},
		"a long stem":      {"node-a", strings.Repeat("s", 64)},
	} {
		ta := hostApp(t, c.host)
		args := append([]string{"key", "request", "--boundary", "dev", "--socket", nowhere, "--out", dir}, reqNames...)
		if c.stem != "" {
			args = append(args, "--stem", c.stem)
		}
		if code := ta.do(args...); code != 2 || !strings.Contains(ta.err.String(), "--stem") {
			t.Errorf("%s: exit %d; %s", name, code, ta.err.String())
		}
	}
	// 63 characters is the longest name: "dev-", 50 of the host, "-" and 8 digits.
	if stem := newRequest(t, hostApp(t, strings.Repeat("h", 50)), sock, "dev", dir); len(stem) != 63 {
		t.Errorf("a stem of %d characters", len(stem))
	}
}

// verifies: REQ-PKI-068
// A renewal with the files of the earlier round still in the folders, the old fixed name among them: the newest good answer
// is installed, what is left over is skipped with the reason, and a request with no answer yet changes nothing. A failed
// answer whose certificate ends later than the installed one fails the command.
func TestKeyInstallTakesTheNewestGoodAnswer(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := hostApp(t, "node-a")
	r := newStemRun(t)
	const old = "dev-x509-intermediate"
	newRequest(t, ta, sock, "dev", r.req, "--stem", old)
	answerTo(t, r.root, r.req, r.ans, old, time.Now().Add(-30*24*time.Hour), nil)
	if code, got := r.install(t, ta, sock, "dev"); code != 0 || got[old] != "installed" {
		t.Fatalf("the old fixed name: exit %d, %v", code, got)
	}

	renewal := newRequest(t, ta, sock, "dev", r.req)
	if code, got := r.install(t, ta, sock, "dev"); code != 0 || got[old] != "installed" || got[renewal] != "no-answer" {
		t.Fatalf("a renewal with no answer yet: exit %d, %v", code, got)
	}

	answerTo(t, r.root, r.req, r.ans, renewal, time.Now().Add(-time.Minute), nil)
	n := f.count()
	code, got := r.install(t, ta, sock, "dev")
	if code != 0 || got[renewal] != "installed" || got[old] != "skipped older-answer" || f.count() != n+1 {
		t.Fatalf("the renewal: exit %d, %v", code, got)
	}
	newest := f.installed[f.count()-1].GetChain()[0]
	if want, _ := pem.Decode(mustReadFile(t, filepath.Join(r.ans, renewal+".cert.pem"))); string(newest) != string(want.Bytes) {
		t.Fatal("another certificate than the renewal's was handed to key@")
	}

	// The earlier answer has ended meanwhile: it is left over and fails nothing.
	answerTo(t, r.root, r.req, r.ans, old, time.Now().AddDate(-2, 0, 0), nil)
	if code, got := r.install(t, ta, sock, "dev"); code != 0 || got[old] != "skipped older-certificate validity" || got[renewal] != "installed" {
		t.Fatalf("an old answer that ended: exit %d, %v", code, got)
	}

	// A later request whose answer names another file in its result.json is refused, and the command says so; the good one
	// is still the one installed.
	third := newRequest(t, ta, sock, "dev", r.req)
	answerTo(t, r.root, r.req, r.ans, third, time.Now().Add(-time.Second), func(m map[string]any) {
		m["artifacts"].([]map[string]string)[0]["name"] = renewal + ".cert.pem"
	})
	code, got = r.install(t, ta, sock, "dev")
	if code != 3 || !strings.HasPrefix(got[third], "refused ") || got[renewal] != "installed" {
		t.Fatalf("a later request with a bad answer: exit %d, %v", code, got)
	}

	// --stem picks one, and nothing else is read.
	n = f.count()
	if code, got := r.install(t, ta, sock, "dev", "--stem", renewal); code != 0 || len(got) != 1 || got[renewal] != "installed" || f.count() != n+1 {
		t.Fatalf("--stem: exit %d, %v", code, got)
	}
	if code, _ := r.install(t, ta, sock, "dev", "--stem", "no-such-request"); code != 1 {
		t.Errorf("a stem with no request: exit %d", code)
	}
}

// verifies: REQ-PKI-068
// A request belongs to an install when it is for the key that key@ holds for the boundary on the node. The requests of a
// second node of the boundary and of the boundary dev-2, in the same folders, are never taken for this node's.
func TestKeyInstallTellsRequestsApartByTheirKey(t *testing.T) {
	node1, node2, dev2 := newFakeHandoff(t), newFakeHandoff(t), newFakeHandoff(t)
	sock1, sock2, sock3 := serveHandoff(t, node1), serveHandoff(t, node2), serveHandoff(t, dev2)
	r := newStemRun(t)
	stem1 := newRequest(t, hostApp(t, "node-1"), sock1, "dev", r.req)
	stem2 := newRequest(t, hostApp(t, "node-2"), sock2, "dev", r.req)
	stem3 := newRequest(t, hostApp(t, "node-1"), sock3, "dev-2", r.req)
	// The other two have certificates that end later.
	answerTo(t, r.root, r.req, r.ans, stem1, time.Now().Add(-48*time.Hour), nil)
	answerTo(t, r.root, r.req, r.ans, stem2, time.Now().Add(-time.Minute), nil)
	answerTo(t, r.root, r.req, r.ans, stem3, time.Now().Add(-time.Minute), nil)
	ta := hostApp(t, "node-1")
	code, got := r.install(t, ta, sock1, "dev")
	if code != 0 || got[stem1] != "installed" || got[stem2] != "skipped another-key" || got[stem3] != "skipped another-key" || node1.count() != 1 {
		t.Fatalf("node 1: exit %d, %v", code, got)
	}
	if code, got := r.install(t, ta, sock2, "dev"); code != 0 || got[stem2] != "installed" || got[stem1] != "skipped another-key" {
		t.Fatalf("node 2: exit %d, %v", code, got)
	}
	// A name that is asked for does not make another key's request this node's.
	if code, _ := r.install(t, ta, sock1, "dev", "--stem", stem3); code != 1 || node1.count() != 1 {
		t.Errorf("the stem of another boundary: exit %d", code)
	}
}

// verifies: REQ-PKI-068
// A renewal that went wrong fails the command whatever the times of the request files say, and so does one the certifier
// refused: it has no certificate that could say it is an earlier round's.
func TestKeyInstallDoesNotPassOverAFailedRenewal(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := hostApp(t, "node-a")
	r := newStemRun(t)
	first := newRequest(t, ta, sock, "dev", r.req)
	answerTo(t, r.root, r.req, r.ans, first, time.Now().Add(-30*24*time.Hour), nil)
	renewal := newRequest(t, ta, sock, "dev", r.req)
	// The renewal's file looks older, as after a copy that does not keep times.
	written(t, r.req, renewal, 3*time.Hour)
	answerTo(t, r.root, r.req, r.ans, renewal, time.Now().Add(-time.Minute), func(m map[string]any) {
		m["artifacts"].([]map[string]string)[0]["name"] = first + ".cert.pem"
	})
	code, got := r.install(t, ta, sock, "dev")
	if code != 3 || !strings.HasPrefix(got[renewal], "refused ") || got[first] != "installed" {
		t.Fatalf("a renewal with a bad answer: exit %d, %v", code, got)
	}

	if err := os.Remove(filepath.Join(r.ans, renewal+".cert.pem")); err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(mustReadFile(t, filepath.Join(r.req, renewal+".csr.pem")))
	b, _ := json.Marshal(map[string]any{
		"handoff": 1, "type": "x509-intermediate", "request_sha256": handoff.RequestDigest(blk.Bytes),
		"outcome": "refused", "reasons": []string{"policy"},
	})
	writeFile(t, filepath.Join(r.ans, renewal+".result.json"), b)
	written(t, r.req, renewal, 3*time.Hour)
	if code, got := r.install(t, ta, sock, "dev"); code != 3 || got[renewal] != "refused policy" {
		t.Fatalf("a renewal the certifier refused: exit %d, %v", code, got)
	}
}

// verifies: REQ-PKI-068
// Good answers to requests that ask different things, and two certificates of which neither is newer, are not chosen
// between: nothing is installed and the command asks for --stem.
func TestKeyInstallAsksForAStemWhenItCannotChoose(t *testing.T) {
	for name, tc := range map[string]struct {
		extra []string
		later time.Duration
	}{
		"another subject":  {[]string{"--common-name", "Another Name"}, time.Hour},
		"another dns zone": {[]string{"--dns-zone", "other.example.org"}, time.Hour},
		"a full tie":       {nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHandoff(t)
			sock := serveHandoff(t, f)
			ta := hostApp(t, "node-a")
			r := newStemRun(t)
			first := newRequest(t, ta, sock, "dev", r.req)
			second := newRequest(t, ta, sock, "dev", r.req, tc.extra...)
			nb := time.Now().Add(-2 * time.Hour)
			answerTo(t, r.root, r.req, r.ans, first, nb, nil)
			answerTo(t, r.root, r.req, r.ans, second, nb.Add(tc.later), nil)
			code, got := r.install(t, ta, sock, "dev")
			if code != 3 || f.count() != 0 || got[first] != "skipped choose-stem" || got[second] != "skipped choose-stem" {
				t.Fatalf("exit %d, installs %d, %v", code, f.count(), got)
			}
			said := ta.out.String() + ta.err.String()
			if !strings.Contains(said, "--stem") || !strings.Contains(said, first) || !strings.Contains(said, second) {
				t.Errorf("the command does not name the stems: %s", said)
			}
			if code, got := r.install(t, ta, sock, "dev", "--stem", first); code != 0 || got[first] != "installed" || f.count() != 1 {
				t.Fatalf("--stem: exit %d, %v", code, got)
			}
		})
	}
}

// verifies: REQ-PKI-068
// An answer that cannot be read is refused for its request and the others are still looked at. It fails the command
// unless its certificate can be read and ends no later than the installed one.
func TestKeyInstallGoesOnPastAnAnswerItCannotRead(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := hostApp(t, "node-a")
	r := newStemRun(t)
	left := newRequest(t, ta, sock, "dev", r.req)
	good := newRequest(t, ta, sock, "dev", r.req)
	answerTo(t, r.root, r.req, r.ans, good, time.Now().Add(-time.Minute), nil)
	cert := filepath.Join(r.ans, left+".cert.pem")
	if err := os.Symlink(filepath.Join(r.ans, good+".cert.pem"), cert); err != nil {
		t.Fatal(err)
	}
	code, got := r.install(t, ta, sock, "dev")
	if code != 3 || f.count() != 1 || got[good] != "installed" || got[left] != "refused malformed" {
		t.Fatalf("a certificate that is a link: exit %d, installs %d, %v", code, f.count(), got)
	}
	if said := ta.out.String() + ta.err.String(); !strings.Contains(said, left+".cert.pem") {
		t.Errorf("the file is not named: %s", said)
	}

	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	answerTo(t, r.root, r.req, r.ans, left, time.Now().Add(-48*time.Hour), nil)
	writeFile(t, filepath.Join(r.ans, left+".result.json"), make([]byte, maxAnswerFile+1))
	if code, got := r.install(t, ta, sock, "dev"); code != 0 || got[left] != "skipped older-certificate malformed" || got[good] != "installed" {
		t.Fatalf("an earlier round's answer with a result above the cap: exit %d, %v", code, got)
	}
}

// verifies: REQ-PKI-068
// Requests that are all for another key are counted and said to be that, not to be missing.
func TestKeyInstallSaysThatTheRequestsAreForAnotherKey(t *testing.T) {
	here, other := newFakeHandoff(t), newFakeHandoff(t)
	sock, sockOther := serveHandoff(t, here), serveHandoff(t, other)
	ta := hostApp(t, "node-a")
	r := newStemRun(t)
	newRequest(t, ta, sockOther, "dev", r.req)
	newRequest(t, ta, sockOther, "dev", r.req)
	code, _ := r.install(t, ta, sock, "dev")
	said := ta.out.String() + ta.err.String()
	if code != 1 || !strings.Contains(said, "2 request(s)") || !strings.Contains(said, "another key") {
		t.Fatalf("exit %d: %s", code, said)
	}
}

// verifies: REQ-PKI-067
// --replace says which request to replace with --stem; alone it means nothing and is a usage error.
func TestKeyRequestReplaceNeedsAStem(t *testing.T) {
	ta := hostApp(t, "node-a")
	dir := t.TempDir()
	args := append([]string{"key", "request", "--boundary", "dev", "--socket", filepath.Join(t.TempDir(), "no.sock"), "--out", dir, "--replace"}, reqNames...)
	if code := ta.do(args...); code != 2 || !strings.Contains(ta.err.String(), "--replace needs --stem") {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
}

// verifies: REQ-PKI-068
// The end of a failed answer's certificate does not alone say that it is an earlier round's: the installed certificate
// copied under the renewal's name ends with it, and a renewal certified for one day ends long before it.
func TestKeyInstallDoesNotTakeAShortEndForAnEarlierRound(t *testing.T) {
	for name, cert := range map[string]func(t *testing.T, r *stemRun, first, renewal string) []byte{
		// The result file is the renewal's, and the certificate beside it the one that is installed already.
		"the installed certificate under the renewal's name": func(t *testing.T, r *stemRun, first, renewal string) []byte {
			answerTo(t, r.root, r.req, r.ans, renewal, time.Now().Add(-time.Minute), nil)
			return mustReadFile(t, filepath.Join(r.ans, first+".cert.pem"))
		},
		"a renewal certified for one day": func(t *testing.T, r *stemRun, _, renewal string) []byte {
			nb := time.Now().Add(-time.Minute)
			csrPEM := mustReadFile(t, filepath.Join(r.req, renewal+".csr.pem"))
			return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issueFor(t, r.root, csrPEM, nb, nb.Add(24*time.Hour))})
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHandoff(t)
			sock := serveHandoff(t, f)
			ta := hostApp(t, "node-a")
			r := newStemRun(t)
			first := newRequest(t, ta, sock, "dev", r.req)
			answerTo(t, r.root, r.req, r.ans, first, time.Now().Add(-30*24*time.Hour), nil)
			renewal := newRequest(t, ta, sock, "dev", r.req)
			writeFile(t, filepath.Join(r.ans, renewal+".cert.pem"), cert(t, r, first, renewal))
			code, got := r.install(t, ta, sock, "dev")
			if code != 3 || !strings.HasPrefix(got[renewal], "refused ") || got[first] != "installed" {
				t.Fatalf("exit %d, %v", code, got)
			}
		})
	}
}

// verifies: REQ-PKI-068
// A failing install in text output still says which answer failed and which certificate was installed.
func TestKeyInstallSaysInTextWhatFailedAndWhatWasInstalled(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := hostApp(t, "node-a")
	r := newStemRun(t)
	first := newRequest(t, ta, sock, "dev", r.req)
	answerTo(t, r.root, r.req, r.ans, first, time.Now().Add(-30*24*time.Hour), nil)
	renewal := newRequest(t, ta, sock, "dev", r.req)
	answerTo(t, r.root, r.req, r.ans, renewal, time.Now().Add(-time.Minute), func(m map[string]any) {
		m["artifacts"].([]map[string]string)[0]["name"] = first + ".cert.pem"
	})
	ta.out.Reset()
	code := ta.do("key", "install", r.ans, "--boundary", "dev", "--socket", sock, "--requests", r.req, "--ca-bundle", r.bundle)
	said := ta.out.String()
	if code != 3 || !strings.Contains(said, first+": installed") || !strings.Contains(said, renewal+": refused (") {
		t.Fatalf("exit %d: %s", code, said)
	}
}

// verifies: REQ-PKI-068
// An answer to a request that cannot be read is refused: there is nothing to check it against.
func TestKeyInstallRefusesAnAnswerToAnUnreadableRequest(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := hostApp(t, "node-a")
	r := newStemRun(t)
	first := newRequest(t, ta, sock, "dev", r.req)
	answerTo(t, r.root, r.req, r.ans, first, time.Now().Add(-30*24*time.Hour), nil)
	broken := newRequest(t, ta, sock, "dev", r.req)
	answerTo(t, r.root, r.req, r.ans, broken, time.Now().Add(-time.Minute), nil)
	writeFile(t, filepath.Join(r.req, broken+".csr.pem"), []byte("not a request"))
	if code, got := r.install(t, ta, sock, "dev"); code != 3 || got[broken] != "refused malformed" || got[first] != "installed" {
		t.Fatalf("exit %d, %v", code, got)
	}
}
