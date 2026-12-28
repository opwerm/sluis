//go:build sluis_test

package sessiond_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"regexp"
	"strings"
	"testing"

	"connectrpc.com/connect"

	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/rpc"
)

var tags = regexp.MustCompile(`<[^>]*>`)

// pageText is what a person reads in the main part of a page: the text between the tags, one space between the pieces.
func pageText(r *typev2alpha1.HttpReply) string {
	_, body, _ := strings.Cut(string(r.GetBody()), "<main>")
	return strings.Join(strings.Fields(tags.ReplaceAllString(body, " ")), " ")
}

var (
	styleElement = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
	entryStyle   = regexp.MustCompile(`style-src (?:'self' )?'sha256-([A-Za-z0-9+/=]+)'`)
)

// The hash that entry allows in each of its policies is the hash of the one style sheet the pages have: the two packages
// are in step, or a browser would show the pages bare. No page has a style attribute, which no policy allows.
func TestThePageStyleIsTheOneEntryAllowsByHash(t *testing.T) {
	e := newEnv(t, nil)
	p := newAuthorize()
	p.req.ClientId = "nobody"
	body := string(e.authorize(p.req).GetBody())
	sheets := styleElement.FindAllStringSubmatch(body, -1)
	if len(sheets) != 1 || strings.Count(body, "<style") != 1 || strings.Contains(body, " style=") {
		t.Fatalf("want one style element and no style attribute in %q", body)
	}
	for _, want := range []string{`<meta name="viewport" `, `<header class="bar">sluis <span>sluis.dev.local.test</span></header>`, "<h1>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	sum := sha256.Sum256([]byte(sheets[0][1]))
	served := base64.StdEncoding.EncodeToString(sum[:])
	for file, n := range map[string]int{"headers.rs": 2, "pages.rs": 2} {
		src, err := os.ReadFile("../../../entry/src/" + file) //nolint:gosec // one of the two files named above
		if err != nil {
			t.Fatal(err)
		}
		all := entryStyle.FindAllStringSubmatch(string(src), -1)
		if len(all) != n {
			t.Fatalf("entry's %s holds %d style-src hashes, want %d", file, len(all), n)
		}
		for _, m := range all {
			if m[1] != served {
				t.Errorf("entry's %s allows sha256-%s, the pages have a style sheet with sha256-%s", file, m[1], served)
			}
		}
	}
}

// A refusal that is shown to a person, because it cannot be sent to the client, shows a generic message and the request
// identifier and nothing else: the same words whatever the cause, no value of the request, and the identifier that entry
// made for this request (so the person can quote it and the audit record of the refusal is found by it). An identifier
// that is not a plain token is not shown.
//
// verifies: REQ-UX-001
func TestARefusalPageShowsAGenericMessageAndTheRequestIdentifier(t *testing.T) {
	const reference = "Sign-in could not continue The request was not valid. Go back to the application and start again. If you ask for help, give this reference: "
	canaries := []string{"nobody-CANARY", "STATE-CANARY", "evil.example.test", "NONCE-CANARY"}
	causes := map[string]func(e *env, ctx context.Context) *typev2alpha1.HttpReply{
		"an unknown client": func(e *env, ctx context.Context) *typev2alpha1.HttpReply {
			p := newAuthorize()
			p.req.ClientId, p.req.State, p.req.Nonce = "nobody-CANARY", "STATE-CANARY", "NONCE-CANARY"
			return call(ctx, t, e.client.Authorize, p.req)
		},
		"a redirect_uri that is not registered": func(e *env, ctx context.Context) *typev2alpha1.HttpReply {
			p := newAuthorize()
			p.req.RedirectUri, p.req.State = "https://evil.example.test/cb", "STATE-CANARY"
			return call(ctx, t, e.client.Authorize, p.req)
		},
		"a callback with no cookie": func(e *env, ctx context.Context) *typev2alpha1.HttpReply {
			return call(ctx, t, e.client.Callback, &sessionv2alpha1.CallbackRequest{Code: "c", State: "STATE-CANARY"})
		},
		"a callback with a state that is not ours": func(e *env, ctx context.Context) *typev2alpha1.HttpReply {
			cb, _ := e.started()
			cb.State = "STATE-CANARY"
			return call(ctx, t, e.client.Callback, cb)
		},
	}
	for name, run := range causes {
		for _, id := range []string{"0192f3a4-7c1e-4b8a-9d2e-5a6b7c8d9e0f", "b1946ac9-2b3c-4d5e-8f60-71829304a5b6"} {
			t.Run(name+"/"+id, func(t *testing.T) {
				e := newEnv(t, nil)
				r := run(e, rpc.WithCorrelationID(context.Background(), id))
				if r.GetStatus() != 400 || !strings.HasPrefix(headerOf(r, "Content-Type")[0], "text/html") {
					t.Fatalf("status %d, content type %v", r.GetStatus(), headerOf(r, "Content-Type"))
				}
				if got := pageText(r); got != reference+id {
					t.Errorf("the page reads %q", got)
				}
				for _, c := range canaries {
					if strings.Contains(string(r.GetBody()), c) {
						t.Errorf("the page repeats %q", c)
					}
				}
			})
		}
	}
	t.Run("an identifier that is not a token is not shown", func(t *testing.T) {
		e := newEnv(t, nil)
		r := causes["an unknown client"](e, rpc.WithCorrelationID(context.Background(), `"><script>x</script>`))
		if got := pageText(r); got != strings.TrimSuffix(reference, " If you ask for help, give this reference: ") || strings.Contains(string(r.GetBody()), "script") {
			t.Errorf("the page reads %q", got)
		}
	})
}

// call sends the request with ctx and returns the reply, which must not be an error.
func call[Req any](ctx context.Context, t *testing.T, f func(context.Context, *connect.Request[Req]) (*connect.Response[typev2alpha1.HttpReply], error), req *Req) *typev2alpha1.HttpReply {
	t.Helper()
	res, err := f(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}
