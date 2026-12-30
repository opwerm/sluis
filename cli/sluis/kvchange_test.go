package main

import (
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const versionsAnswer = `{"versions":[{"version":"2","state":"VERSION_STATE_DELETED","createdAt":"2026-01-02T03:04:05Z",
	"deletedAt":"2026-01-03T00:00:00Z"},{"version":"3","state":"VERSION_STATE_LIVE","createdAt":"2026-01-02T03:04:05Z"}]}`

// verifies: REQ-KV-032
func TestKVChangesOfVersionsNameThem(t *testing.T) {
	f, ta, _ := kvApp(t)
	calls := serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) { kvAnswer(w, 200, versionsAnswer) })
	for i, c := range []struct{ command, method string }{{"delete", "Delete"}, {"undelete", "Undelete"}, {"destroy", "Destroy"}} {
		want := "2 deleted 2026-01-02T03:04:05Z deleted_at 2026-01-03T00:00:00Z\n3 live 2026-01-02T03:04:05Z\n"
		if code := ta.do("kv", c.command, "dev", "a/b", "--versions", "2,3", "--if-match", "e1"); code != 0 || ta.out.String() != want {
			t.Fatalf("%s: exit = %d, stdout %q, stderr %q", c.command, code, ta.out.String(), ta.err.String())
		}
		body := map[string]any{"store": "dev", "path": "a/b", "versions": []any{"2", "3"}, "if_match": "e1"}
		if calls.methods[i] != c.method || !reflect.DeepEqual(calls.bodies[i], body) || calls.auth[i] != "Bearer exchanged-for-kv" {
			t.Fatalf("%s: call = %s %v", c.command, calls.methods[i], calls.bodies[i])
		}
	}
	if code := ta.do("kv", "delete", "dev", "a/b", "--versions", "2", "--versions", "3", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if b := calls.bodies[3]; b["if_match"] != nil || len(b["versions"].([]any)) != 2 {
		t.Fatalf("body = %v", b)
	}
	kv := ta.object(t)["kv"].(map[string]any)
	first := kv["versions"].([]any)[0].(map[string]any)
	if first["version"] != float64(2) || first["state"] != "deleted" || first["deleted_at"] != "2026-01-03T00:00:00Z" {
		t.Fatalf("kv = %v", kv)
	}
}

// verifies: REQ-KV-032
func TestKVDestroysAWholeSecretOnlyWithAnEtag(t *testing.T) {
	f, ta, _ := kvApp(t)
	calls := serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) { kvAnswer(w, 200, `{}`) })
	for _, args := range [][]string{
		{},
		{"--secret"},
		{"--secret", "--if-match", ""},
		{"--if-match", "e1"},
		{"--secret", "--versions", "1", "--if-match", "e1"},
		{"--versions", "0"},
		{"--versions", ""},
		{"--versions", "1,,2"},
		{"--versions", "-1"},
	} {
		if code := ta.do(append([]string{"kv", "destroy", "dev", "a"}, args...)...); code != 2 {
			t.Errorf("%q: exit = %d", args, code)
		}
	}
	if len(calls.methods) != 0 {
		t.Fatalf("a refused command called: %v", calls.bodies)
	}
	if code := ta.do("kv", "destroy", "dev", "a", "--secret", "--if-match", "e1", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if want := map[string]any{"store": "dev", "path": "a", "secret": true, "if_match": "e1"}; !reflect.DeepEqual(calls.bodies[0], want) {
		t.Fatalf("body = %v", calls.bodies[0])
	}
	if kv := ta.object(t)["kv"].(map[string]any); kv["secret_destroyed"] != true || kv["versions"] != nil {
		t.Fatalf("kv = %v", kv)
	}
	// Versions with an answer that names none: the command does not say that it is done.
	if code := ta.do("kv", "destroy", "dev", "a", "--versions", "1"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
}

func TestKVChangesAreSentAgainWhileTheirOutcomeIsOpen(t *testing.T) {
	f, ta, waits := kvApp(t)
	for name, c := range map[string]struct {
		args   []string
		answer string
	}{
		"delete":   {[]string{"delete", "dev", "a", "--versions", "2"}, versionsAnswer},
		"undelete": {[]string{"undelete", "dev", "a", "--versions", "2"}, versionsAnswer},
		"versions": {[]string{"destroy", "dev", "a", "--versions", "2"}, versionsAnswer},
		"secret":   {[]string{"destroy", "dev", "a", "--secret", "--if-match", "e1"}, `{}`},
		"metadata": {[]string{"metadata", "dev", "a", "--max-versions", "3", "--if-match", "e1"}, `{"metadata":{"etag":"e2"}}`},
		"rewrap":   {[]string{"rewrap", "dev"}, `{"generation":1}`},
	} {
		*waits = nil
		calls := serveKV(f, func(n int, _ string, _ map[string]any, w http.ResponseWriter) {
			if n == 0 {
				kvAnswer(w, 503, `{}`)
				return
			}
			kvAnswer(w, 200, c.answer)
		})
		args := append([]string{"kv"}, c.args...)
		if code := ta.do(args...); code != 0 || len(calls.bodies) != 2 || !reflect.DeepEqual(calls.bodies[0], calls.bodies[1]) {
			t.Errorf("%s: exit = %d, bodies %v, stderr %q", name, code, calls.bodies, ta.err.String())
		}
		if !slices.Equal(*waits, kvPauses[:1]) {
			t.Errorf("%s: waits = %v", name, *waits)
		}
		calls = serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) { kvAnswer(w, 503, `{}`) })
		if code := ta.do(args...); code != 1 || len(calls.methods) != len(kvPauses)+1 || !strings.Contains(ta.err.String(), "not confirmed") {
			t.Errorf("%s: exit = %d, %d calls, stderr %q", name, code, len(calls.methods), ta.err.String())
		}
	}
	// The first attempt may have destroyed the secret, or there never was one: the command says what it knows and not `done`.
	serveKV(f, func(n int, _ string, _ map[string]any, w http.ResponseWriter) {
		kvAnswer(w, []int{503, 404}[min(n, 1)], `{}`)
	})
	code := ta.do("kv", "destroy", "dev", "a", "--secret", "--if-match", "e1")
	if out := ta.err.String(); code != 1 || !strings.Contains(out, "may have done it") || !strings.Contains(out, "not found") {
		t.Fatalf("exit = %d, stderr %q", code, out)
	}
}

func TestKVRefusalsOfAChangeNameItsCause(t *testing.T) {
	f, ta, _ := kvApp(t)
	calls := serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) {
		kvAnswer(w, 400, `{"code":"failed_precondition","message":"SECRET-VALUE"}`)
	})
	for words, args := range map[string][]string{
		"to bring back is destroyed": {"undelete", "dev", "a", "--versions", "1"},
		"nothing was destroyed":      {"destroy", "dev", "a", "--secret", "--if-match", "old"},
		"the settings are not":       {"metadata", "dev", "a", "--cas-required", "false", "--if-match", "old"},
	} {
		n := len(calls.methods)
		code := ta.do(append([]string{"kv"}, args...)...)
		if code != 3 || len(calls.methods) != n+1 || !strings.Contains(ta.err.String(), words) || strings.Contains(ta.err.String(), "SECRET-VALUE") {
			t.Errorf("%q: exit = %d, stderr %q", args, code, ta.err.String())
		}
	}
}

// verifies: REQ-KV-032
func TestKVMetadataChangesOnlyTheSettingsThatAreGiven(t *testing.T) {
	f, ta, _ := kvApp(t)
	calls := serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) {
		kvAnswer(w, 200, `{"metadata":{"currentVersion":"2","maxVersions":3,"etag":"e2"}}`)
	})
	for i, c := range []struct {
		args []string
		want map[string]any
	}{
		{[]string{"--max-versions", "0"}, map[string]any{"max_versions": float64(0)}},
		{[]string{"--cas-required", "false"}, map[string]any{"cas_required": false}},
		{[]string{"--delete-version-after", "0"}, map[string]any{"delete_version_after": "0s"}},
		{[]string{"--delete-version-after", "720h", "--max-versions", "3"}, map[string]any{"delete_version_after": "2592000s", "max_versions": float64(3)}},
		{[]string{"--custom", "owner=a=b", "--custom", "note="}, map[string]any{"custom_metadata": map[string]any{"pairs": map[string]any{"owner": "a=b", "note": ""}}}},
		{[]string{"--no-custom"}, map[string]any{"custom_metadata": map[string]any{}}},
	} {
		if code := ta.do(append([]string{"kv", "metadata", "dev", "a", "--if-match", "e1"}, c.args...)...); code != 0 || !strings.Contains(ta.out.String(), `etag: "e2"`) {
			t.Fatalf("%q: exit = %d, stdout %q, stderr %q", c.args, code, ta.out.String(), ta.err.String())
		}
		c.want["store"], c.want["path"], c.want["if_match"] = "dev", "a", "e1"
		if calls.methods[i] != "PutMetadata" || !reflect.DeepEqual(calls.bodies[i], c.want) {
			t.Errorf("%q: call = %s %v", c.args, calls.methods[i], calls.bodies[i])
		}
	}
	n := len(calls.methods)
	for _, args := range [][]string{
		{"--max-versions", "3"},
		{"--if-match", "e1"},
		{"--if-match", "", "--max-versions", "3"},
		{"--if-match", "e1", "--max-versions", ""},
		{"--if-match", "e1", "--cas-required", "yes"},
		{"--if-match", "e1", "--delete-version-after", "-1h"},
		{"--if-match", "e1", "--custom", "owner"},
		{"--if-match", "e1", "--custom", "a=1", "--custom", "a=2"},
		{"--if-match", "e1", "--custom", "a=1", "--no-custom"},
	} {
		if code := ta.do(append([]string{"kv", "metadata", "dev", "a"}, args...)...); code != 2 {
			t.Errorf("%q: exit = %d", args, code)
		}
	}
	if len(calls.methods) != n {
		t.Fatalf("a refused command called: %v", calls.bodies[n:])
	}
}

// verifies: REQ-KV-032
func TestKVRewrapGoesThroughAllPagesAndSaysWhenOneIsOld(t *testing.T) {
	for name, c := range map[string]struct {
		pages []uint32 // the generation of each page; 0 is a page with no secret
		args  []string
		code  int
		words string
	}{
		"all new":              {[]uint32{2, 2, 0}, []string{"--generation", "2"}, 0, "store dev: 4 versions seen, 2 rewrapped, generation 2"},
		"newer than asked for": {[]uint32{3}, []string{"--generation", "2"}, 1, "sealed under generation 3, and 2 was asked for"},
		"one page is newer":    {[]uint32{2, 3}, []string{"--generation", "2"}, 1, "Set least_generations to 3"},
		"one step newer":       {[]uint32{1026}, []string{"--generation", "2"}, 1, "Set least_generations to 1026 in the KeyPlan on every board, then rotate again directly after, and run this"},
		"too far to copy":      {[]uint32{2, 1027}, []string{"--generation", "2"}, 1, "Do NOT copy that number into least_generations. Run sluis key rotate --store dev --generation 2 on every board"},
		"above the plan":       {[]uint32{4294901760}, []string{"--generation", "4294901759"}, 1, "do not put it into the KeyPlan: rotate again until the new generation is above 4294901760"},
		"the highest entry":    {[]uint32{4294901759}, []string{"--generation", "4294901758"}, 1, "Set least_generations to 4294901759 in the KeyPlan"},
		"not asked for":        {[]uint32{1, 1}, nil, 0, "generation 1"},
		"one page is old":      {[]uint32{2, 1, 2}, []string{"--generation", "2"}, 1, "sealed under generation 1, which is older than 2"},
		"old and not asked":    {[]uint32{1, 2}, nil, 1, "sealed under generation 1, which is older than 2"},
		"an empty store":       {[]uint32{0}, []string{"--generation", "2"}, 0, "holds no secret"},
	} {
		f, ta, _ := kvApp(t)
		calls := serveKV(f, func(n int, _ string, _ map[string]any, w http.ResponseWriter) {
			next, seen, moved := "", 2, 1
			if n < len(c.pages)-1 {
				next = `,"nextPageToken":"AQID"`
			}
			if c.pages[n] == 0 {
				seen, moved = 0, 0
			}
			kvAnswer(w, 200, fmt.Sprintf(`{"versionsSeen":%d,"versionsRewrapped":%d,"generation":%d%s}`, seen, moved, c.pages[n], next))
		})
		code := ta.do(append([]string{"kv", "rewrap", "dev"}, c.args...)...)
		said := ta.out.String()
		if c.code != 0 {
			said = ta.err.String()
		}
		if code != c.code || !strings.Contains(said, c.words) || len(calls.bodies) != len(c.pages) {
			t.Errorf("%s: exit = %d, %d pages, stdout %q, stderr %q", name, code, len(calls.bodies), ta.out.String(), ta.err.String())
			continue
		}
		for i, b := range calls.bodies {
			if (i > 0) != (b["page_token"] == "AQID") {
				t.Errorf("%s: page %d asked with %v", name, i, b)
			}
		}
	}
}

func TestKVRewrapReportsWhatItDidBeforeItStopped(t *testing.T) {
	f, ta, _ := kvApp(t)
	serveKV(f, func(n int, _ string, _ map[string]any, w http.ResponseWriter) {
		if n == 0 {
			kvAnswer(w, 200, `{"versionsSeen":7,"versionsRewrapped":5,"generation":2,"nextPageToken":"AQID"}`)
			return
		}
		kvAnswer(w, 403, `{}`)
	})
	if code := ta.do("kv", "rewrap", "dev", "--output", "json"); code != 3 {
		t.Fatalf("exit = %d", code)
	}
	o := ta.object(t)
	r := o["kv"].(map[string]any)["rewrap"].(map[string]any)
	if r["versions_seen"] != float64(7) || r["versions_rewrapped"] != float64(5) || !strings.Contains(o["error"].(string), "after 7 versions") {
		t.Fatalf("object = %v", o)
	}
}
