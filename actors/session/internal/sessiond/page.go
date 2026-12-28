package sessiond

import (
	"context"
	"html"
	"net/url"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// The frame of every page of sluis: the language, the character set, the viewport, one style sheet, a bar that says whose
// sign-in this is, and one main part under one heading. The style sheet is a constant in one style element: the
// Content-Security-Policies that entry sends allow exactly this text by its SHA-256 hash (actors/entry/src/headers.rs and
// pages.rs), and no other style, so no page has a style attribute. A test compares the two.
const pageStyle = `:root{color-scheme:light dark;
--ui-color-canvas:#f5f8f8;--ui-color-surface:#fff;--ui-color-text:#0f2329;--ui-color-text-muted:#3f565b;--ui-color-border:#d3e0e2;--ui-color-border-strong:#6a8187;--ui-color-accent:#0a6670;--ui-color-on-accent:#fff;--ui-color-selected:#e8f0f1;--ui-color-focus:#0a6670;--ui-color-danger:#a8231c;--ui-color-danger-surface:#fdecea;--ui-color-warning:#7a4d00;--ui-color-warning-surface:#fff3d6;--ui-color-success:#136339;--ui-color-success-surface:#e3f4ea;
--ui-font-sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;--ui-font-mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
--ui-text-xs:.75rem;--ui-text-sm:.875rem;--ui-text-md:1rem;--ui-text-lg:1.25rem;--ui-text-xl:1.5rem;
--ui-space-1:4px;--ui-space-2:8px;--ui-space-3:12px;--ui-space-4:16px;--ui-space-5:24px;--ui-space-6:32px;--ui-space-7:48px;
--ui-radius-sm:6px;--ui-radius-lg:16px;--ui-width-text:62ch;--ui-height-bar:56px;--ui-size-target:44px;--ui-size-focus:2px}
@media(prefers-color-scheme:dark){:root{--ui-color-canvas:#0b171b;--ui-color-surface:#12262c;--ui-color-text:#e8f1f2;--ui-color-text-muted:#a9bfc3;--ui-color-border:#2f4a51;--ui-color-border-strong:#7a959b;--ui-color-accent:#6fd0d8;--ui-color-on-accent:#06242a;--ui-color-selected:#1a333a;--ui-color-focus:#6fd0d8;--ui-color-danger:#ffa299;--ui-color-danger-surface:#3a1714;--ui-color-warning:#f2c062;--ui-color-warning-surface:#33260a;--ui-color-success:#72d7a2;--ui-color-success-surface:#0f2e1f}}
*{box-sizing:border-box}
body{margin:0;background:var(--ui-color-canvas);color:var(--ui-color-text);font:var(--ui-text-md)/1.5 var(--ui-font-sans);overflow-wrap:anywhere}
.bar{min-height:var(--ui-height-bar);padding:0 var(--ui-space-4);display:flex;align-items:center;gap:var(--ui-space-2);background:var(--ui-color-surface);border-bottom:1px solid var(--ui-color-border);font-weight:600}
.bar span{color:var(--ui-color-text-muted);font-weight:400;font-size:var(--ui-text-sm)}
main{width:min(100% - 32px,30rem);margin:var(--ui-space-7) auto;padding:var(--ui-space-6);background:var(--ui-color-surface);border:1px solid var(--ui-color-border);border-radius:var(--ui-radius-lg)}
main.wide{width:min(100% - 32px,46rem);background:none;border:0;padding:0}
h1{font-size:var(--ui-text-xl);line-height:1.2;margin:0 0 var(--ui-space-2);text-wrap:balance}
h2{font-size:var(--ui-text-lg);line-height:1.3;margin:var(--ui-space-6) 0 var(--ui-space-2)}
h3{font-size:var(--ui-text-md);margin:0;display:flex;flex-wrap:wrap;align-items:center;gap:var(--ui-space-2)}
p{margin:0 0 var(--ui-space-4);max-width:var(--ui-width-text)}
p:empty{margin:0}
.lead,.help{color:var(--ui-color-text-muted)}.help{font-size:var(--ui-text-sm)}
a{color:var(--ui-color-accent)}
:focus-visible{outline:var(--ui-size-focus) solid var(--ui-color-focus);outline-offset:2px}
button,.way a{display:inline-flex;align-items:center;justify-content:center;text-align:center;max-width:100%;min-height:var(--ui-size-target);padding:var(--ui-space-2) var(--ui-space-4);border:1px solid var(--ui-color-border-strong);border-radius:var(--ui-radius-sm);background:var(--ui-color-surface);color:var(--ui-color-text);font:600 var(--ui-text-md)/1.2 var(--ui-font-sans);text-decoration:none;cursor:pointer}
button:hover,.way a:hover{background:var(--ui-color-selected)}
.main{background:var(--ui-color-accent);border-color:var(--ui-color-accent);color:var(--ui-color-on-accent)}
.main:hover{background:var(--ui-color-accent);text-decoration:underline}
.danger{color:var(--ui-color-danger);border-color:var(--ui-color-danger)}
.stack{display:grid;gap:var(--ui-space-3);margin:var(--ui-space-4) 0}
.stack form,.way{display:grid;margin:0}
.pair{display:grid;grid-template-columns:1fr 1fr;gap:var(--ui-space-3);margin:var(--ui-space-4) 0}
dl{margin:0 0 var(--ui-space-4);display:grid;grid-template-columns:minmax(7rem,auto) 1fr;gap:var(--ui-space-1) var(--ui-space-4)}
dt{color:var(--ui-color-text-muted)}dd{margin:0;grid-column:2;min-width:0}
code,dd[data-sluis-field=resource-uri]{font-family:var(--ui-font-mono);font-size:var(--ui-text-sm)}
dd[data-sluis-field=user_code]{font:600 var(--ui-text-xl)/1.3 var(--ui-font-mono)}
.note{padding:var(--ui-space-3) var(--ui-space-4);border-radius:var(--ui-radius-sm);background:var(--ui-color-warning-surface);color:var(--ui-color-warning);margin:var(--ui-space-3) 0 var(--ui-space-4)}
.badge{font-size:var(--ui-text-xs);font-weight:600;padding:2px var(--ui-space-2);border-radius:var(--ui-radius-sm);background:var(--ui-color-success-surface);color:var(--ui-color-success)}
fieldset{border:0;padding:0;margin:0 0 var(--ui-space-4)}legend{font-weight:600;padding:0;margin-bottom:var(--ui-space-1)}
.check{display:flex;gap:var(--ui-space-3);align-items:center;min-height:var(--ui-size-target);border-top:1px solid var(--ui-color-border)}
.check input{width:20px;height:20px;flex:none;accent-color:var(--ui-color-accent)}
[data-sluis-changes]{color:var(--ui-color-warning);font-size:var(--ui-text-sm);font-weight:600}
input[type=text]{display:block;width:100%;min-height:var(--ui-size-target);padding:var(--ui-space-2) var(--ui-space-3);border:1px solid var(--ui-color-border-strong);border-radius:var(--ui-radius-sm);background:var(--ui-color-surface);color:inherit;font:var(--ui-text-lg) var(--ui-font-mono)}
label{font-weight:600}.check label{font-weight:400}
.ref{margin:var(--ui-space-5) 0 0;padding-top:var(--ui-space-4);border-top:1px solid var(--ui-color-border);color:var(--ui-color-text-muted);font-size:var(--ui-text-sm)}
ul.cards{list-style:none;margin:0;padding:0}
.card{padding:var(--ui-space-4) var(--ui-space-5);background:var(--ui-color-surface);border:1px solid var(--ui-color-border);border-radius:var(--ui-radius-lg);margin:0 0 var(--ui-space-3)}
.card dl{margin:var(--ui-space-3) 0}
@media(max-width:599px){main{margin:var(--ui-space-4) auto;padding:var(--ui-space-5) var(--ui-space-4)}dl{grid-template-columns:1fr;gap:0}dd{grid-column:1;margin-bottom:var(--ui-space-2)}.card button{width:100%}}
`

// pageDocument is the whole of a page. host is the host of the issuer, or empty. head is markup for the head, attrs the
// attributes of the body and of main: each is written as it is, so the one who calls has escaped it. title is a constant.
func pageDocument(host, head, bodyAttrs, mainAttrs, title, body string) string {
	if host != "" {
		host = " <span>" + html.EscapeString(host) + "</span>"
	}
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">` + head + `<title>` + html.EscapeString(title) + `</title><style>` + pageStyle + `</style></head>
<body` + bodyAttrs + `><header class="bar">sluis` + host + `</header><main` + mainAttrs + `><h1>` + html.EscapeString(title) + `</h1>
` + body + `</main></body></html>
`
}

// boundaryKey is the context key of the reader of the Boundary, from which a page takes the host of the issuer.
type boundaryKey struct{}

// pageContext gives each call the means to read the issuer. It reads nothing itself: a page does, when one is made.
func (s *Service) pageContext() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			return next(context.WithValue(ctx, boundaryKey{}, s.opts.Config.Boundary), req)
		}
	}
}

// issuerHost is the host of the issuer for the bar of a page. It is empty when it cannot be read: the page is shown without it.
func issuerHost(ctx context.Context) string {
	read, ok := ctx.Value(boundaryKey{}).(func(context.Context) (*configv2alpha1.Boundary, error))
	if !ok {
		return ""
	}
	b, err := read(ctx)
	if err != nil {
		return ""
	}
	return hostOf(b.GetIssuer())
}

// htmlReply is a page of sluis with its headers, never cached.
func htmlReply(status int, page string, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	hs := append([]*typev2alpha1.Header{header("Content-Type", "text/html; charset=utf-8")}, noStore()...)
	return reply(status, []byte(page), append(hs, h...)...)
}

// pageOf is a page of sluis with no more than a marker, a title and a body.
func pageOf(ctx context.Context, marker, title, body string) string {
	wide := ""
	if marker == "sessions" {
		wide = ` class="wide"`
	}
	return pageDocument(issuerHost(ctx), "", ` data-sluis-page="`+marker+`"`, wide, title, body+requestRef(ctx))
}

// hostOf is the host, with its port, of an address, or empty.
func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return u.Host
}
