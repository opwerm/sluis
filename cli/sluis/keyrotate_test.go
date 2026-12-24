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

	krefusal "github.com/truvity/atoom/common/refusal"
	keyv2alpha1 "sluis.id/v2/gen/go/sluis/key/v2alpha1"
	"sluis.id/v2/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/v2/kits/go/cli"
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
	f := &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Audited: true}}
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

	f.resp = &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Already: true, Audited: true}
	ta = newTestApp(t)
	if code := ta.do("key", "rotate", "--boundary", "prod", "--store", "team", "--generation", "2", "--socket", sock, "--output", "json"); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, ta.err.String())
	}
	o, _ := ta.object(t)["rotate"].(map[string]any)
	if o["store"] != "team" || o["generation"] != float64(2) || o["already"] != true || o["audited"] != true {
		t.Errorf("the rotate member: %v", o)
	}
	if f.got[1].GetGeneration() != 2 {
		t.Errorf("the generation was not sent: %v", f.got[1])
	}
}

func TestKeyRotateSaysWhatWentWrong(t *testing.T) {
	for _, c := range []struct {
		name string
		f    *fakeRotation
		code int
		want string
	}{
		{"not audited", &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 2}}, cli.ExitFailed, "audit fact"},
		{"refused", &fakeRotation{err: krefusal.New(connect.CodeFailedPrecondition, "recipient", "keyplan.recipients")}, cli.ExitRefused, "recipient"},
		{"the store is down", &fakeRotation{err: krefusal.New(connect.CodeUnavailable, "store", "")}, cli.ExitFailed, "could not be asked"},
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
	} {
		if code := newTestApp(t).do(args...); code != cli.ExitUsage {
			t.Errorf("%v: exit %d, want a usage error", args, code)
		}
	}
}
