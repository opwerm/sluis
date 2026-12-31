//go:build sluis_test

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"

	krefusal "atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/kits/go/cli"
)

// fakeRotation is key@'s admin service: it keeps the request and answers with what a test sets.
type fakeRotation struct {
	keyv2alpha1connect.UnimplementedKeyAdminServiceHandler
	resp *keyv2alpha1.RotateStoreKeyResponse
	err  error
	got  []*keyv2alpha1.RotateStoreKeyRequest
}

func (f *fakeRotation) RotateStoreKey(_ context.Context, req *connect.Request[keyv2alpha1.RotateStoreKeyRequest]) (*connect.Response[keyv2alpha1.RotateStoreKeyResponse], error) {
	f.got = append(f.got, req.Msg)
	if f.err != nil {
		return nil, f.err
	}
	return connect.NewResponse(f.resp), nil
}

func serveRotation(t *testing.T, f *fakeRotation) string {
	t.Helper()
	return serveKeyAdminStandIn(t, f)
}

// serveKeyAdminStandIn serves a stand-in for key@'s admin service on a socket of its own.
func serveKeyAdminStandIn(t *testing.T, f keyv2alpha1connect.KeyAdminServiceHandler) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(keyv2alpha1connect.NewKeyAdminServiceHandler(f))
	srv := &http.Server{Handler: mux, Protocols: new(http.Protocols)} //nolint:gosec // a test server on a socket of its own
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetUnencryptedHTTP2(true)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func TestKeyRotateReportsTheNewGeneration(t *testing.T) {
	f := &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Audited: true, Finished: true}}
	sock := serveRotation(t, f)
	ta := newTestApp(t)
	if code := ta.do("key", "rotate", "--boundary", "prod", "--store", "team", "--socket", sock); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, ta.err.String())
	}
	if out := ta.out.String(); !strings.Contains(out, "store team: generation 2 of its key is made") || !strings.Contains(out, "rewrap") {
		t.Errorf("the text: %q", out)
	}
	if len(f.got) != 1 || f.got[0].GetStore() != "team" || f.got[0].GetGeneration() != 0 {
		t.Errorf("key@ was asked %v", f.got)
	}

	f.resp = &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Already: true, Audited: true, Finished: true}
	ta = newTestApp(t)
	if code := ta.do("key", "rotate", "--boundary", "prod", "--store", "team", "--generation", "2", "--socket", sock, "--output", "json"); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, ta.err.String())
	}
	o, _ := ta.object(t)["rotate"].(map[string]any)
	if o["store"] != "team" || o["generation"] != float64(2) || o["already"] != true || o["audited"] != true || o["finished"] != true {
		t.Errorf("the rotate member: %v", o)
	}
	if f.got[1].GetGeneration() != 2 {
		t.Errorf("the generation was not sent: %v", f.got[1])
	}
}

// A generation above the new one that the board does not open is no plain success: the command has an exit code of its own, says the
// number to go above, and does not tell to move the older values yet.
//
// verifies: REQ-KEYS-361
func TestKeyRotateSaysThatItIsNotFinished(t *testing.T) {
	for _, c := range []struct {
		name             string
		already, audited bool
		want             string
	}{
		{"made", false, true, "generation 2 is made, but 1001 stands above it, and another board may use it: this is NOT finished. " +
			"Set least_generations to 1001 in the KeyPlan on every board, then rotate again directly after. Do not give 1001 to --generation: that makes nothing"},
		{"repeated", true, true, "generation 2 was there already, but 1001 stands above it"},
		{"not audited too", false, false, "could also not make the audit fact durable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Above: 1001, Already: c.already, Audited: c.audited}}
			sock := serveRotation(t, f)
			ta := newTestApp(t)
			if code := ta.do("key", "rotate", "--boundary", "prod", "--store", "team", "--socket", sock); code != 6 {
				t.Errorf("exit %d", code)
			}
			if said := ta.err.String(); !strings.Contains(said, c.want) || strings.Contains(said+ta.out.String(), "rewrap") {
				t.Errorf("standard output %q, standard error %q", ta.out.String(), said)
			}
			ta = newTestApp(t)
			if code := ta.do("key", "rotate", "--boundary", "prod", "--store", "team", "--socket", sock, "--output", "json"); code != 6 {
				t.Errorf("json: exit %d", code)
			}
			o := ta.object(t)
			r, _ := o["rotate"].(map[string]any)
			if o["outcome"] != "failed" || o["exit_code"] != float64(6) || r["generation"] != float64(2) || r["above"] != float64(1001) || r["finished"] != false {
				t.Errorf("the object: %v", o)
			}
		})
	}
}

// A board says "already" of any generation that it uses, also of one that nobody here asked for. So the command says that nothing was made and
// that nobody knows whose the generation is, and its advice depends on that.
func TestKeyRotateDoesNotSayWhoMadeAGenerationThatWasThere(t *testing.T) {
	for _, c := range []struct{ flag, name, older string }{
		{"--store", "team", "sluis kv rewrap team --generation 1001 moves the older ones"},
		{"--program-key", "photos.root", "the program moves the older ones"},
	} {
		sock := serveRotation(t, &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 1001, Already: true, Audited: true, Finished: true}})
		ta := newTestApp(t)
		if code := ta.do("key", "rotate", "--boundary", "prod", c.flag, c.name, "--generation", "1001", "--socket", sock); code != cli.ExitOK {
			t.Errorf("%s: exit %d: %s", c.flag, code, ta.err.String())
		}
		out := ta.out.String()
		for _, want := range []string{"generation 1001 of its key was there already", "nothing was made", "does not say who made it",
			"only when a rotation of yours printed this number. If so, " + c.older} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: %q does not hold %q", c.flag, out, want)
			}
		}
		if strings.Contains(out, "is made") || strings.Contains(out, "Then set it") {
			t.Errorf("%s: %q reads as a new generation", c.flag, out)
		}
	}
}

// key@ of an older release answers without the field `finished`, and one that could not read the store after the write says false. The command
// does not take that as done, and says what to do. It names no number for the KeyPlan, because there is none.
//
// verifies: REQ-KEYS-364
func TestKeyRotateDoesNotTakeAnOlderAnswerAsFinished(t *testing.T) {
	for _, c := range []struct {
		name string
		resp *keyv2alpha1.RotateStoreKeyResponse
		want string
	}{
		{"made", &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Audited: true}, "generation 2 is made, but key@ on this board does not say if another generation stands above it: " +
			"do not take this as finished. Run the command again with --generation 2. When it says the same, key@ is older than this command"},
		{"repeated", &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Already: true, Audited: true}, "generation 2 was there already, but key@ on this board does not say"},
		{"not audited", &keyv2alpha1.RotateStoreKeyResponse{Generation: 2}, "update it on this board first. key@ could also not make the audit fact durable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			sock := serveRotation(t, &fakeRotation{resp: c.resp})
			ta := newTestApp(t)
			if code := ta.do("key", "rotate", "--boundary", "prod", "--store", "team", "--socket", sock); code != 6 {
				t.Errorf("exit %d", code)
			}
			said := ta.err.String()
			if !strings.Contains(said, c.want) || strings.Contains(said, "least_generations") || strings.Contains(said+ta.out.String(), "rewrap") {
				t.Errorf("standard output %q, standard error %q", ta.out.String(), said)
			}
			ta = newTestApp(t)
			if code := ta.do("key", "rotate", "--boundary", "prod", "--store", "team", "--socket", sock, "--output", "json"); code != 6 {
				t.Errorf("json: exit %d", code)
			}
			o := ta.object(t)
			r, _ := o["rotate"].(map[string]any)
			if _, named := r["above"]; named || o["outcome"] != "failed" || o["exit_code"] != float64(6) || r["finished"] != false {
				t.Errorf("the object: %v", o)
			}
		})
	}
}

// A generation that is too far above the new one is named on a line of its own, with the command that shows if another board is still on it,
// and with the words that its number has no place in the KeyPlan. It does not change the exit code. No text tells to put a number into the
// KeyPlan that the KeyPlan does not take.
//
// verifies: REQ-KEYS-363
func TestKeyRotateNamesAGenerationThatIsTooFar(t *testing.T) {
	const line = "\nGeneration 2049 stands far above it. Do NOT copy that number into least_generations"
	for _, c := range []struct {
		name string
		args []string
		resp *keyv2alpha1.RotateStoreKeyResponse
		code int
		want []string
		not  string
	}{
		{"finished", []string{"--store", "team"}, &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Far: 2049, Audited: true, Finished: true}, 0,
			[]string{"store team: generation 2 of its key is made", line, "sluis key rotate --boundary prod --store team --generation 2. It must say \"was there already\"",
				"Restart key@ on a board that refuses with \"generation\""}, "to 2049"},
		{"not finished", []string{"--program-key", "photos.root"}, &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Above: 900, Far: 2049, Audited: true}, 6,
			[]string{"Set least_generations to 900", line, "--program-key photos.root --generation 2."}, "to 2049"},
		{"no number for the KeyPlan", []string{"--store", "team"}, &keyv2alpha1.RotateStoreKeyResponse{Generation: 4294901759, Above: 4294901760, Audited: true}, 6,
			[]string{"do not put it into the KeyPlan: rotate again until the new generation is above 4294901760"}, "Set least_generations"},
	} {
		t.Run(c.name, func(t *testing.T) {
			sock := serveRotation(t, &fakeRotation{resp: c.resp})
			args := append([]string{"key", "rotate", "--boundary", "prod", "--socket", sock}, c.args...)
			ta := newTestApp(t)
			if code := ta.do(args...); code != c.code {
				t.Errorf("exit %d, want %d", code, c.code)
			}
			said := ta.out.String() + ta.err.String()
			for _, w := range c.want {
				if !strings.Contains(said, w) {
					t.Errorf("%q does not hold %q", said, w)
				}
			}
			if strings.Contains(said, c.not) {
				t.Errorf("%q holds %q", said, c.not)
			}
			ta = newTestApp(t)
			ta.do(append(args, "--output", "json")...)
			r, _ := ta.object(t)["rotate"].(map[string]any)
			if far, has := r["far"]; has != (c.resp.GetFar() != 0) || has && far != float64(c.resp.GetFar()) {
				t.Errorf("the object: %v", r)
			}
		})
	}
}

func TestKeyRotateSaysWhatWentWrong(t *testing.T) {
	for _, c := range []struct {
		name string
		f    *fakeRotation
		code int
		want string
	}{
		{"not audited", &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Finished: true}}, cli.ExitFailed, "audit fact"},
		{"refused", &fakeRotation{err: krefusal.New(connect.CodeFailedPrecondition, "recipient", "keyplan.recipients")}, cli.ExitRefused, "recipient"},
		{"the store is down", &fakeRotation{err: krefusal.New(connect.CodeUnavailable, "store", "")}, cli.ExitFailed, "could not be asked"},
		{"opens none", &fakeRotation{err: krefusal.New(connect.CodeUnavailable, "wrap", "")}, cli.ExitFailed, "Run the command again: each run goes past up to 16"},
		{"opens none, the way out", &fakeRotation{err: krefusal.New(connect.CodeUnavailable, "wrap", "")}, cli.ExitFailed, "into least_generations of the KeyPlan, and rotate then"},
		{"not root", &fakeRotation{err: connect.NewError(connect.CodePermissionDenied, errors.New("caller"))}, cli.ExitFailed, "root"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ta := newTestApp(t)
			if code := ta.do("key", "rotate", "--store", "team", "--socket", serveRotation(t, c.f)); code != c.code {
				t.Errorf("exit %d, want %d", code, c.code)
			}
			if !strings.Contains(ta.err.String(), c.want) {
				t.Errorf("standard error %q does not hold %q", ta.err.String(), c.want)
			}
		})
	}
	for _, args := range [][]string{
		{"key", "rotate", "--boundary", "prod"},
		{"key", "rotate", "--store", "team"},
		{"key", "rotate", "--boundary", "prod", "--store", "team", "extra"},
		{"key", "rotate", "--boundary", "prod", "--store", "team", "--generation", "4294967296"},
		{"key", "rotate", "--boundary", "prod", "--store", "team", "--purpose", "cookie"},
		{"key", "rotate", "--boundary", "prod", "--program-key", "photos.root", "--purpose", "cookie"},
		{"key", "rotate", "--boundary", "prod", "--store", "team", "--tenant", "acme"},
		{"key", "rotate", "--boundary", "prod", "--tenant", "acme"},
	} {
		if code := newTestApp(t).do(args...); code != cli.ExitUsage {
			t.Errorf("%v: exit %d, want a usage error", args, code)
		}
	}
}

// A key that is named by its purpose is asked for so, and what the command says to do next is that of the purpose. It names no
// command that there is not.
//
// verifies: REQ-KEYS-379
func TestKeyRotateByPurposeSaysWhatComesNext(t *testing.T) {
	for _, c := range []struct {
		purpose, tenant, name, next string
	}{
		{"grant", "", "purpose grant: generation 2", "nothing more is needed: a grant lives a minute"},
		{"cookie", "", "purpose cookie: generation 2", "nothing more is needed: what an older generation sealed lasts a day at most"},
		{"chain", "acme", "purpose chain of tenant acme: generation 2", "runs out by itself"},
		{"data", "acme", "purpose data of tenant acme: generation 2", "sluis persons rewrap --data-generation 2, as a person of that tenant, moves the older ones"},
		{"data", "", "purpose data of the boundary: generation 2", "do not take an older generation away"},
		{"credential", "acme", "purpose credential of tenant acme: generation 2", "sluis persons rewrap --credential-generation 2, as a person of that tenant, moves the older ones"},
		{"evidence", "acme", "purpose evidence of tenant acme: generation 2", "never taken away"},
	} {
		t.Run(c.purpose+" "+c.tenant, func(t *testing.T) {
			f := &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Far: 2049, Audited: true, Finished: true}}
			sock := serveRotation(t, f)
			args := []string{"key", "rotate", "--boundary", "prod", "--purpose", c.purpose, "--socket", sock}
			again := "sluis key rotate --boundary prod --purpose " + c.purpose
			if c.tenant != "" {
				args = append(args, "--tenant", c.tenant)
				again += " --tenant " + c.tenant
			}
			ta := newTestApp(t)
			if code := ta.do(args...); code != cli.ExitOK {
				t.Fatalf("exit %d: %s", code, ta.err.String())
			}
			out := ta.out.String()
			for _, want := range []string{c.name, c.next, "least_generations", again + " --generation 2."} {
				if !strings.Contains(out, want) {
					t.Errorf("%q does not hold %q", out, want)
				}
			}
			backup := "Take a backup now and verify it: an older archive cannot be restored together with the audit log. " + c.name
			if got := strings.Contains(out, backup); got != (c.purpose == "evidence") || !got && strings.Contains(out, "backup") {
				t.Errorf("%q: the advice to take a backup is wrong", out)
			}
			nots := []string{"key retire", "key generations"}
			if c.purpose != "credential" && (c.purpose != "data" || c.tenant == "") {
				nots = append(nots, "rewrap")
			}
			for _, not := range nots {
				if strings.Contains(out, not) {
					t.Errorf("%q holds %q", out, not)
				}
			}
			if got := f.got[0]; got.GetPurpose() != c.purpose || got.GetTenant() != c.tenant || got.GetStore() != "" || got.GetProgramKey() != "" {
				t.Errorf("key@ was asked %v", got)
			}
			ta = newTestApp(t)
			ta.do(append(args, "--output", "json")...)
			r, _ := ta.object(t)["rotate"].(map[string]any)
			_, hasTenant := r["tenant"]
			_, hasStore := r["store"]
			if r["purpose"] != c.purpose || hasTenant != (c.tenant != "") || hasTenant && r["tenant"] != c.tenant || hasStore {
				t.Errorf("the object: %v", r)
			}

			f.resp = &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Already: true, Audited: true, Finished: true}
			ta = newTestApp(t)
			if code := ta.do(args...); code != cli.ExitOK {
				t.Fatalf("exit %d: %s", code, ta.err.String())
			}
			for _, want := range []string{"was there already", "nothing was made", "Of the older values: ", c.next} {
				if !strings.Contains(ta.out.String(), want) {
					t.Errorf("%q does not hold %q", ta.out.String(), want)
				}
			}
		})
	}
}

// A refusal of a rotation by purpose is said in words, with the reason and the field as they came.
//
// verifies: REQ-KEYS-379
func TestKeyRotateByPurposeSaysWhyItWasRefused(t *testing.T) {
	for _, c := range []struct {
		code               connect.Code
		reason, path, want string
	}{
		{connect.CodeInvalidArgument, "purpose", "purpose", "mac and pseudonym get no new generation"},
		{connect.CodeInvalidArgument, "tenant", "tenant", "required with chain, credential and evidence"},
		{connect.CodeFailedPrecondition, "no-key", "purpose", "There is no key of that purpose and tenant yet"},
		{connect.CodeInvalidArgument, "schema", "store", "key@ on this board is older than this command"},
		{connect.CodeFailedPrecondition, "recipient", "keyplan.recipients", "recipient, keyplan.recipients"},
	} {
		sock := serveRotation(t, &fakeRotation{err: krefusal.New(c.code, c.reason, c.path)})
		ta := newTestApp(t)
		if code := ta.do("key", "rotate", "--boundary", "prod", "--purpose", "mac", "--socket", sock); code != cli.ExitRefused {
			t.Errorf("%s: exit %d", c.reason, code)
		}
		if !strings.Contains(ta.err.String(), c.want) || !strings.Contains(ta.err.String(), "refused: "+c.reason) {
			t.Errorf("%s: standard error %q does not hold %q", c.reason, ta.err.String(), c.want)
		}
		ta = newTestApp(t)
		ta.do("key", "rotate", "--boundary", "prod", "--purpose", "mac", "--socket", sock, "--output", "json")
		if reasons, _ := ta.object(t)["reasons"].([]any); len(reasons) == 0 || reasons[0] != c.reason {
			t.Errorf("%s: the reasons of the object are %v", c.reason, reasons)
		}
	}
}

// A rotation of an evidence key that is not finished has made a generation all the same, so the advice to take a backup is given too.
// No other purpose gets it.
//
// verifies: REQ-KEYS-379
func TestKeyRotateOfAnEvidenceKeyThatIsNotFinishedAsksForABackup(t *testing.T) {
	for _, purpose := range []string{"evidence", "data"} {
		t.Run(purpose, func(t *testing.T) {
			f := &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Above: 1001, Audited: true}}
			sock := serveRotation(t, f)
			ta := newTestApp(t)
			if code := ta.do("key", "rotate", "--boundary", "prod", "--purpose", purpose, "--tenant", "acme", "--socket", sock); code != 6 {
				t.Errorf("exit %d", code)
			}
			said := ta.err.String()
			if !strings.Contains(said, "NOT finished") {
				t.Errorf("standard error %q", said)
			}
			if got := strings.Contains(said, "Take a backup now and verify it: an older archive cannot be restored together with the audit log."); got != (purpose == "evidence") {
				t.Errorf("standard error %q: the advice to take a backup is wrong", said)
			}
		})
	}
}

// A generation without a time of making cannot be waited from: the command says what to do, and the exit code is that of the rotation.
func TestKeyRotateSaysThatTheGenerationHasNoTime(t *testing.T) {
	f := &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Audited: true, Finished: true, Undated: true}}
	sock := serveRotation(t, f)
	ta := newTestApp(t)
	if code := ta.do("key", "rotate", "--boundary", "prod", "--store", "team", "--socket", sock); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, ta.err.String())
	}
	if out := ta.out.String(); !strings.Contains(out, "does not say when it was made") || !strings.Contains(out, "rotate once more") {
		t.Errorf("the text: %q", out)
	}
}
