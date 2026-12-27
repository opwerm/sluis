package sessiond

import (
	"context"
	"encoding/base64"
	"errors"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// The forms of the pages of sluis that act for a signed-in person: the approval of a device and the sign-out. A post is
// believed only with three things that a page of another site cannot have together: the sealed form cookie, which is
// SameSite=Strict; the token in the form, which the cookie holds too; and, in entry, a Fetch Metadata that says same-origin.

// FormCookie is the name of the cookie that holds the sealed FormBinding of the page a browser was last shown. entry reads
// this name for the posts of those pages and no other route.
const FormCookie = "__Host-sluis_form"

const (
	// formAddr is the address kind the form cookie is sealed to.
	formAddr = "form"
	// formLife is how long a page's form works.
	formLife = 5 * time.Minute

	formDevice   = "device"
	formSignout  = "signout"
	formSessions = "sessions"
)

// errForm says the post is not the answer to the page this browser was shown.
var errForm = errors.New("sessiond: not the form that was shown")

func setFormCookie(value string, maxAge int) *typev2alpha1.Header {
	return header("Set-Cookie", FormCookie+"="+value+"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="+strconv.Itoa(maxAge))
}

func clearFormCookie() *typev2alpha1.Header { return setFormCookie("", 0) }

// bindForm makes the token of a form and the cookie that holds it with what the page showed. Every page has a new token, so of
// two pages open in one browser only the later one can be answered: an answer always means what that page showed.
func (s *Service) bindForm(ctx context.Context, b *sessionv2alpha1.FormBinding, now time.Time) (csrf string, cookie *typev2alpha1.Header, err error) {
	if b.Csrf, err = randomToken(); err != nil {
		return "", nil, internal("random", err)
	}
	b.ExpiresAt = timestamppb.New(now.Add(formLife))
	id, err := randomID()
	if err != nil {
		return "", nil, internal("random", err)
	}
	env, err := s.keys.sealFlow(ctx, formAddr, id, b)
	if err != nil {
		return "", nil, unavailable("key", err)
	}
	return b.Csrf, setFormCookie(id+"."+base64.RawURLEncoding.EncodeToString(env), int(formLife/time.Second)), nil
}

// openForm opens the form cookie of a post and holds it to the page, the token and the time. errForm says the post is refused;
// any other error is key@ failing.
func (s *Service) openForm(ctx context.Context, page, cookie, csrf string, now time.Time) (*sessionv2alpha1.FormBinding, error) {
	b := &sessionv2alpha1.FormBinding{}
	item, err := flowOfCookie(formAddr, cookie, b)
	if err != nil {
		return nil, errForm
	}
	switch err := s.keys.openFlows(ctx, item); {
	case errors.Is(err, errNotOurs):
		return nil, errForm
	case err != nil:
		return nil, unavailable("key", err)
	}
	if b.GetPage() != page || b.GetExpiresAt() == nil || !now.Before(b.GetExpiresAt().AsTime()) ||
		b.GetCsrf() == "" || !equal(b.GetCsrf(), csrf) {
		return nil, errForm
	}
	return b, nil
}

// htmlPage is a page of sluis: no script, never cached, and nothing in it that is not escaped by the one that wrote body.
// marker is the data-sluis-page of the body, title a constant.
func htmlPage(ctx context.Context, status int, marker, title, body string, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	var b strings.Builder
	b.WriteString(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>` + html.EscapeString(title) + `</title></head>
<body data-sluis-page="` + marker + `"><h1>` + html.EscapeString(title) + `</h1>
` + body + requestRef(ctx) + `</body></html>
`)
	if status == 0 {
		status = http.StatusOK
	}
	hs := append([]*typev2alpha1.Header{header("Content-Type", "text/html; charset=utf-8")}, noStore()...)
	return reply(status, []byte(b.String()), append(hs, h...)...)
}

// csrfField is the hidden field that carries the token of a form.
func csrfField(csrf string) string {
	return `<input type="hidden" name="csrf" value="` + html.EscapeString(csrf) + `">`
}
