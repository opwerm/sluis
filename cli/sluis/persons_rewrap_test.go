package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// servePages gives the fake issuer a PersonsService whose Rewrap answers the pages in turn, and then status and `{}`.
func servePages(f *fakeIDP, status int, pages ...string) *kvCalls {
	calls := &kvCalls{}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.persons = func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		calls.mu.Lock()
		defer calls.mu.Unlock()
		n := len(calls.methods)
		calls.methods = append(calls.methods, strings.TrimPrefix(r.URL.Path, "/sluis.persons.v2alpha1.PersonsService/"))
		calls.auth = append(calls.auth, r.Header.Get("Authorization"))
		calls.bodies = append(calls.bodies, body)
		if n < len(pages) {
			kvAnswer(w, http.StatusOK, pages[n])
			return
		}
		kvAnswer(w, status, `{}`)
	}
	return calls
}

// verifies: REQ-SUBJ-104
func TestPersonsRewrapGoesThroughEveryPage(t *testing.T) {
	f, ta := signedIn(t)
	calls := servePages(f, 500,
		`{"seen":2,"rewrapped":2,"dataGeneration":2,"nextPageToken":"0.a"}`,
		`{"nextPageToken":"4."}`,
		`{"seen":1,"rewrapped":1,"credentialGeneration":3}`)
	if code := ta.do("persons", "rewrap", "--data-generation", "2", "--credential-generation", "3"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	want := "3 records seen, 3 sealed again; data key: generation 2; credential key: generation 3\nrun it again: retire an older generation only after a run that ends with exit 0 and seals nothing\n"
	if got := ta.out.String(); got != want {
		t.Errorf("text = %q", got)
	}
	if len(calls.methods) != 3 || calls.methods[0] != "Rewrap" || calls.auth[0] != "Bearer exchanged-for-sessions" ||
		calls.bodies[1]["page_token"] != "0.a" || calls.bodies[2]["page_token"] != "4." {
		t.Errorf("sent %v %v %v", calls.methods, calls.auth, calls.bodies)
	}
}

// verifies: REQ-SUBJ-105
func TestPersonsRewrapIsNotFinished(t *testing.T) {
	for name, c := range map[string]struct {
		args  []string
		pages []string
		wants []string
	}{
		"records that do not open": {
			pages: []string{`{"seen":3,"rewrapped":2,"unreadable":1,"unreadableKinds":["upstream-link"],"dataGeneration":2}`},
			wants: []string{"3 records seen, 2 sealed again", "do NOT retire", "upstream-link"},
		},
		"records that changed": {
			pages: []string{`{"seen":2,"rewrapped":1,"changed":1,"dataGeneration":2}`},
			wants: []string{"1 records were changed or removed", "do NOT retire", "run it again"},
		},
		"an older generation than asked for": {
			args:  []string{"--data-generation", "3"},
			pages: []string{`{"seen":1,"dataGeneration":2}`},
			wants: []string{"older generation", "data key: generation 2"},
		},
		"the passkeys under an older one": {
			args:  []string{"--credential-generation", "2"},
			pages: []string{`{"seen":1,"credentialGeneration":1}`},
			wants: []string{"older generation", "do NOT retire", "rotated during the run"},
		},
		"pages that disagree": {
			pages: []string{`{"seen":1,"dataGeneration":3,"nextPageToken":"1."}`, `{"seen":1,"dataGeneration":2}`},
			wants: []string{"older generation", "data key: generation 2"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, ta := signedIn(t)
			servePages(f, 500, c.pages...)
			if code := ta.do(append([]string{"persons", "rewrap"}, c.args...)...); code != 1 {
				t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
			}
			for _, want := range c.wants {
				if !strings.Contains(ta.err.String(), want) {
					t.Errorf("%q does not hold %q", ta.err.String(), want)
				}
			}
		})
	}
}

// verifies: REQ-SUBJ-106
func TestPersonsRewrapSaysWhatARefusalAndAStopMean(t *testing.T) {
	f, ta := signedIn(t)
	servePages(f, http.StatusForbidden)
	if code := ta.do("persons", "rewrap"); code != 3 || !strings.Contains(ta.err.String(), "person.rewrap") {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	f, ta = signedIn(t)
	servePages(f, http.StatusServiceUnavailable, `{"seen":50,"rewrapped":50,"dataGeneration":2,"nextPageToken":"0.a"}`)
	if code := ta.do("persons", "rewrap"); code != 1 || !strings.Contains(ta.err.String(), "stopped after 50 records") {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if code := ta.do("persons", "rewrap", "--local"); code != 2 {
		t.Errorf("--local: exit %d", code)
	}
}
