package main

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The aliases of the plans in the table are the redirect URIs that the plan's two clients are registered with: a plan whose
// alias is not registered would send every sign-in to an address sluis refuses, and every module would fail for that. A plan
// that names a secret names a confidential client that may hold its code by the nonce, and the other plans public ones.
func TestEveryAliasOfTheTableIsARegisteredRedirectOfBothClients(t *testing.T) {
	tb, err := loadTable("../expected.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../../installations/local/config/installation-client.json")
	if err != nil {
		t.Fatal(err)
	}
	var clients map[string]struct {
		Kind      string   `json:"kind"`
		PKCE      string   `json:"pkce"`
		Redirects []string `json:"redirects"`
	}
	if err := json.Unmarshal(b, &clients); err != nil {
		t.Fatal(err)
	}
	for _, p := range tb.Plans {
		aliases := []string{p.Alias}
		for _, e := range p.Modules {
			if e.Mode == "errorpage" {
				aliases = append(aliases, p.Alias+"-pages")
				break
			}
		}
		refs := map[string]clientRef{clientID: p.Client, client2ID: p.Client2}
		if p.ClientPost.ID != "" {
			refs[p.ClientPost.ID] = p.ClientPost
		}
		for def, ref := range refs {
			client := cmp.Or(ref.ID, def)
			c, ok := clients[client]
			if !ok {
				t.Fatalf("plan %s: the installation registers no client %s", p.Name, client)
			}
			want := [2]string{"public", ""}
			if ref.SecretEnv != "" {
				want = [2]string{"confidential", "nonce"}
			}
			if got := [2]string{c.Kind, c.PKCE}; got != want {
				t.Errorf("plan %s: client %s is %q with pkce %q, want %q with pkce %q", p.Name, client, got[0], got[1], want[0], want[1])
			}
			for _, a := range aliases {
				if want := "https://" + suiteHost + ":8443/test/a/" + a + "/callback"; !slices.Contains(c.Redirects, want) {
					t.Errorf("plan %s: client %s does not register %s", p.Name, client, want)
				}
			}
		}
	}
}

// The suite does not say which addresses a client that is registered by hand must have for a sign-out; it calls and awaits
// them below the plan's alias. Both logout plans await the return. The back-channel plan awaits the logout token too, at the
// name that the relay of compose.local.yaml gives the suite on the installation's network, and its client is its own: the
// sign-outs of another plan would send tokens of other sessions to the module.
func TestTheClientsOfTheLogoutPlansRegisterTheAddressesTheSuiteAwaits(t *testing.T) {
	tb, err := loadTable("../expected.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../../installations/local/config/installation-client.json")
	if err != nil {
		t.Fatal(err)
	}
	var clients map[string]struct {
		Return  []string `json:"post_logout_redirects"`
		Channel string   `json:"backchannel_logout_uri"`
	}
	if err := json.Unmarshal(b, &clients); err != nil {
		t.Fatal(err)
	}
	relays, err := os.ReadFile("../compose.local.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const suiteAtInstallation = "oidf-suite.local.test"
	if !strings.Contains(string(relays), "aliases: ["+suiteAtInstallation+"]") {
		t.Errorf("no relay of compose.local.yaml has the name %s", suiteAtInstallation)
	}
	users := map[string][]string{}
	for _, p := range tb.Plans {
		users[p.Client.ID] = append(users[p.Client.ID], p.Name)
	}
	for name, channel := range map[string]bool{"rplogout": false, "bclogout": true} {
		p := tb.plan(name)
		if p == nil {
			t.Fatalf("the table has no plan %s", name)
		}
		c := clients[p.Client.ID]
		if want := "https://" + suiteHost + ":8443/test/a/" + p.Alias + "/post_logout_redirect"; !slices.Equal(c.Return, []string{want}) {
			t.Errorf("client %s returns to %v, want %s alone", p.Client.ID, c.Return, want)
		}
		want := ""
		if channel {
			want = "https://" + suiteAtInstallation + ":8443/test/a/" + p.Alias + "/backchannel_logout"
			if !slices.Equal(users[p.Client.ID], []string{name}) {
				t.Errorf("client %s is the client of the plans %v, want %s alone", p.Client.ID, users[p.Client.ID], name)
			}
		}
		if c.Channel != want {
			t.Errorf("client %s is told of a sign-out at %q, want %q", p.Client.ID, c.Channel, want)
		}
	}
}

// The plan's configuration names the discovery address, both clients, and the suite's own browser only for the plan of
// pages (the other plans are driven by a person, because the suite's browser keeps no cookie and cannot give a one-time code).
func TestPlanConfigurationOnlyReadsPagesWithTheScriptedBrowser(t *testing.T) {
	p := planExpectation{Name: "basic", Alias: "sluis-basic"}
	plain, _ := planConfig(p, "sluis-basic", false, os.Getenv)
	if _, has := plain["browser"]; has {
		t.Error("the plan driven by a person has a scripted browser")
	}
	scripted, _ := planConfig(p, "sluis-basic-pages", true, os.Getenv)
	b, _ := json.Marshal(scripted)
	for _, want := range []string{`"discoveryUrl":"` + discoveryURL + `"`, `"client_id":"oidf-suite"`, `"client_id":"oidf-suite-2"`, `"alias":"sluis-basic-pages"`, "Sign-in could not continue", "update-image-placeholder"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the scripted configuration lacks %s: %s", want, b)
		}
	}
}

// fakeSuite is the part of the suite's API that runModule uses, with a test that goes through the states the real one does.
type fakeSuite struct {
	infos   []string // the status, then the result, of each answer of /api/info
	n       atomic.Int32
	started atomic.Bool
	log     string
	who     *person
	urls    []string     // what the test asks a person to visit
	uploads atomic.Int32 // the images it was given; the first one ends it in REVIEW
}

func (f *fakeSuite) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/runner", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"id":"T1"}`)) })
	mux.HandleFunc("POST /api/runner/T1", func(w http.ResponseWriter, _ *http.Request) { f.started.Store(true); _, _ = w.Write([]byte(`{}`)) })
	mux.HandleFunc("DELETE /api/runner/T1", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) })
	mux.HandleFunc("GET /api/info/T1", func(w http.ResponseWriter, _ *http.Request) {
		i := int(f.n.Add(1)) - 1
		if i >= len(f.infos) {
			i = len(f.infos) - 1
		}
		st, res, _ := strings.Cut(f.infos[i], "/")
		if f.uploads.Load() > 0 {
			st, res = "FINISHED", "REVIEW"
		}
		b, _ := json.Marshal(map[string]string{"status": st, "result": res, "version": "5.3.4"})
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /api/runner/browser/T1", func(w http.ResponseWriter, _ *http.Request) {
		b, _ := json.Marshal(map[string][]string{"urls": f.urls, "visited": {}})
		_, _ = w.Write(b)
	})
	mux.HandleFunc("POST /api/runner/browser/T1/visit", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("POST /api/log/T1/images/shot", func(http.ResponseWriter, *http.Request) { f.uploads.Add(1) })
	mux.HandleFunc("GET /api/log/T1", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(f.log)) })
	return mux
}

func runFake(t *testing.T, f *fakeSuite, exp moduleExp, timeout time.Duration) *outcome {
	t.Helper()
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	r := &runner{s: &suite{base: srv.URL, hc: srv.Client()}, who: f.who, timeout: timeout}
	o, err := r.runModule(context.Background(), planExpectation{Name: "p"}, "PLAN", planModule{Name: "m"}, exp)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestRunModuleReadsTheResultAndTheLog(t *testing.T) {
	f := &fakeSuite{infos: []string{"RUNNING/", "WAITING/", "FINISHED/FAILED"}, log: `[
	 {"src":"A","result":"SUCCESS","msg":"ok"},
	 {"src":"B","result":"FAILURE","msg":"The authorization was expected to succeed","error":"invalid_request","error_description":"PKCE with S256 is required"},
	 {"src":"C","result":"WARNING","msg":"w"}]`}
	o := runFake(t, f, moduleExp{}, 30*time.Second)
	if o.Result != "FAILED" || len(o.Failures) != 1 || o.Failures[0] != "B" || len(o.Warnings) != 1 || len(o.Passed) != 1 {
		t.Fatalf("outcome: %+v", o)
	}
	if len(o.Details) != 1 || !strings.Contains(o.Details[0], "PKCE with S256 is required") {
		t.Fatalf("details: %v", o.Details)
	}
}

func TestRunModuleStartsAModuleThatWaitsForItsOperatorOnlyWhenTheTableSaysSo(t *testing.T) {
	f := &fakeSuite{infos: []string{"CONFIGURED/", "CONFIGURED/", "FINISHED/FAILED"}, log: `[]`}
	runFake(t, f, moduleExp{Manual: true}, 30*time.Second)
	if !f.started.Load() {
		t.Error("the module that waits to be started was not started")
	}
	g := &fakeSuite{infos: []string{"CONFIGURED/", "FINISHED/PASSED"}, log: `[]`}
	runFake(t, g, moduleExp{}, 30*time.Second)
	if g.started.Load() {
		t.Error("a module the table does not mark manual was started")
	}
}

// The stand-in for a screenshot is given only after the person signed out and was sent nowhere. A sign-out that failed, or one
// that sent the person back, gives the suite no image, so a module that waits for one does not end as if a page was shown.
func TestRunModuleGivesTheStandInOnlyForASignOutThatStays(t *testing.T) {
	for name, c := range map[string]struct {
		answer, result, note string
	}{
		"stays":     {`<body data-sluis-page="signed-out">`, "REVIEW", noteStaysSignedOut},
		"failed":    {`<body data-sluis-page="signout-failed">`, "TIMEOUT", "could not sign out"},
		"sent back": {`<body data-sluis-page="continue"><a href="https://` + suiteHost + `:8443/test/a/p/post_logout_redirect">`, "TIMEOUT", "was sent back"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeSuite{infos: []string{"WAITING/"}, log: `[{"src":"-","msg":"upload a screenshot","upload":"shot"}]`,
				urls: []string{"https://" + issuerHost + "/end_session?state=x"},
				who:  personAt(t, &signOutInstallation{asks: askingPage, answer: c.answer})}
			// A sign-in form that an earlier visit met says nothing about this one.
			f.who.drv.Asked = true
			o := runFake(t, f, moduleExp{}, 2*time.Second)
			if o.Result != c.result || !strings.Contains(o.Note, c.note) {
				t.Errorf("ended %s with the note %q", o.Result, o.Note)
			}
			if n := f.uploads.Load(); (n > 0) != (c.result == "REVIEW") {
				t.Errorf("%d images were given", n)
			}
		})
	}
}

// A module that does not end is a TIMEOUT, which no table accepts: it is never read as a pass, and never as a skip.
func TestRunModuleThatDoesNotEndIsATimeout(t *testing.T) {
	f := &fakeSuite{infos: []string{"WAITING/"}, log: `[]`}
	o := runFake(t, f, moduleExp{}, time.Second)
	if o.Result != "TIMEOUT" {
		t.Fatalf("result %q", o.Result)
	}
	tb, err := parseTable("schema: 1\nsuite: { release: release-v5.3.4 }\nplans:\n  - name: p\n    plan: x\n    alias: a\n    modules:\n      m: { result: PASSED }\n")
	if err != nil {
		t.Fatal(err)
	}
	o.Plan, o.Module = "p", "m"
	if ds := tb.compare([]outcome{*o}); len(ds) == 0 {
		t.Error("a timeout equals a pass")
	}
}

// The plan and the client authentication are configuration: a confidential client names the variable that holds its secret,
// and a plan made without that variable is an error, not a plan with an empty secret.
func TestPlanConfigurationTakesAClientSecretFromTheEnvironmentOnly(t *testing.T) {
	p := planExpectation{Name: "cert", Client: clientRef{ID: "oidf-conf", SecretEnv: "SECRET_ONE"}, Config: map[string]any{"client_secret_post": map[string]any{"client_id": "oidf-post"}}}
	env := map[string]string{"SECRET_ONE": "s3cret"}
	cfg, err := planConfig(p, "a", false, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	c := cfg["client"].(map[string]any)
	if c["client_id"] != "oidf-conf" || c["client_secret"] != "s3cret" {
		t.Errorf("client: %v", c)
	}
	if cfg["client2"].(map[string]any)["client_id"] != client2ID {
		t.Errorf("client2: %v", cfg["client2"])
	}
	if cfg["client_secret_post"].(map[string]any)["client_id"] != "oidf-post" {
		t.Errorf("extra configuration: %v", cfg["client_secret_post"])
	}
	if _, err := planConfig(p, "a", false, func(string) string { return "" }); err == nil {
		t.Error("a plan was made without the secret of its client")
	}

	p.Config, p.ClientPost = nil, clientRef{ID: "oidf-post", SecretEnv: "SECRET_ONE"}
	cfg, err = planConfig(p, "a", false, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg["client_secret_post"].(map[string]any); c["client_id"] != "oidf-post" || c["client_secret"] != "s3cret" {
		t.Errorf("client_secret_post: %v", c)
	}
}
