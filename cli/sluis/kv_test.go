package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// kvCalls is what the fake `entry` saw of KvService.
type kvCalls struct {
	mu      sync.Mutex
	methods []string
	auth    []string
	bodies  []map[string]any
}

// serveKV gives the fake issuer a KvService: answer is called for each request, with the number of the call from 0.
func serveKV(f *fakeIDP, answer func(n int, method string, body map[string]any, w http.ResponseWriter)) *kvCalls {
	calls := &kvCalls{}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kv = func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		calls.mu.Lock()
		n := len(calls.methods)
		method := strings.TrimPrefix(r.URL.Path, "/sluis.kv.v2alpha1.KvService/")
		calls.methods = append(calls.methods, method)
		calls.auth = append(calls.auth, r.Header.Get("Authorization"))
		calls.bodies = append(calls.bodies, body)
		calls.mu.Unlock()
		answer(n, method, body, w)
	}
	return calls
}

func kvAnswer(w http.ResponseWriter, status int, body string) {
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// kvApp is a signed-in app whose waits are recorded and take no time.
func kvApp(t *testing.T) (*fakeIDP, *testApp, *[]time.Duration) {
	t.Helper()
	f, ta := signedIn(t)
	waits := &[]time.Duration{}
	ta.sleep = func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return nil
	}
	return f, ta, waits
}

const secretValue = `{"password":"SECRET-VALUE"}` + "\n"

const putAnswer = `{"info":{"version":"3","state":"VERSION_STATE_LIVE","createdAt":"2026-01-02T03:04:05Z"}}`

// verifies: REQ-KV-033
func TestKVPutTakesTheValueFromStandardInputOrAFileAndNeverFromAnArgument(t *testing.T) {
	f, ta, _ := kvApp(t)
	calls := serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) { kvAnswer(w, 200, putAnswer) })

	for _, args := range [][]string{
		{"kv", "put", "dev", "a/b", secretValue},
		{"kv", "put", "dev", "a/b", "password=SECRET-VALUE"},
		{"kv", "put", "dev", "a/b", "--value", secretValue},
		{"kv", "put", "dev", "a/b", "--cas", ""},
		{"kv", "put", "dev", "a/b", "--cas", "x"},
	} {
		ta.stdin = strings.NewReader(secretValue)
		if code := ta.do(args...); code != 2 || strings.Contains(ta.err.String()+ta.out.String(), "SECRET-VALUE") {
			t.Fatalf("%q: exit = %d, stderr %q", args[:4], code, ta.err.String())
		}
	}
	if len(calls.methods) != 0 {
		t.Fatalf("a refused command called: %v", calls.methods)
	}

	ta.stdin = strings.NewReader(secretValue)
	if code := ta.do("kv", "put", "dev", "a/b", "--cas", "0"); code != 0 || ta.out.String() != "version 3\n" {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
	file := filepath.Join(t.TempDir(), "value.json")
	if err := os.WriteFile(file, []byte(secretValue), 0o600); err != nil {
		t.Fatal(err)
	}
	ta.stdin = strings.NewReader("")
	if code := ta.do("kv", "put", "dev", "a/b", "--file", file, "--output", "json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	o := ta.object(t)
	kv := o["kv"].(map[string]any)
	if o["command"] != "kv put" || kv["version"] != float64(3) || kv["created_at"] != "2026-01-02T03:04:05Z" ||
		strings.Contains(ta.out.String(), "SECRET-VALUE") {
		t.Fatalf("object = %v", o)
	}
	first, second := calls.bodies[0], calls.bodies[1]
	// The value goes byte for byte, the newline included.
	want := base64.StdEncoding.EncodeToString([]byte(secretValue))
	if first["data"] != want || second["data"] != want || first["cas"] != "0" || second["cas"] != nil {
		t.Fatalf("bodies = %v, %v", first, second)
	}
	if first["request_id"] == second["request_id"] || len(first["request_id"].(string)) != 32 {
		t.Fatalf("two writes have the request ids %v and %v", first["request_id"], second["request_id"])
	}
	if calls.auth[0] != "Bearer exchanged-for-kv" {
		t.Fatalf("Authorization = %q", calls.auth[0])
	}
}

func TestKVPutRefusesAValueBeforeItIsSent(t *testing.T) {
	f, ta, _ := kvApp(t)
	calls := serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) { kvAnswer(w, 200, putAnswer) })
	for name, c := range map[string]struct {
		value string
		code  int
	}{
		"empty":     {"", 2},
		"a list":    {`["SECRET-VALUE"]`, 3},
		"not JSON":  {`{"a":SECRET-VALUE}`, 3},
		"too large": {`{"a":"` + strings.Repeat("x", 256<<10) + `"}`, 3},
	} {
		ta.stdin = strings.NewReader(c.value)
		if code := ta.do("kv", "put", "dev", "a"); code != c.code || strings.Contains(ta.err.String(), "SECRET-VALUE") {
			t.Errorf("%s: exit = %d, stderr %q", name, code, ta.err.String())
		}
	}
	if code := ta.do("kv", "put", "dev", "a", "--file", secretValue); code != 1 || strings.Contains(ta.err.String(), "SECRET-VALUE") {
		t.Errorf("a value as a file name: exit = %d, stderr %q", code, ta.err.String())
	}
	if len(calls.methods) != 0 {
		t.Fatalf("calls = %v", calls.methods)
	}
}

func TestKVPutIsSentAgainWithTheSameRequestID(t *testing.T) {
	f, ta, waits := kvApp(t)
	calls := serveKV(f, func(n int, _ string, _ map[string]any, w http.ResponseWriter) {
		switch n {
		case 0:
			kvAnswer(w, 503, `{"status":503}`)
		case 1:
			kvAnswer(w, 409, `{"status":409}`)
		case 2:
			// The connection is cut with no answer.
			panic(http.ErrAbortHandler)
		default:
			kvAnswer(w, 200, putAnswer)
		}
	})
	ta.stdin = strings.NewReader(secretValue)
	if code := ta.do("kv", "put", "dev", "a"); code != 0 || ta.out.String() != "version 3\n" {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if len(calls.bodies) != 4 || !slices.Equal(*waits, kvPauses) {
		t.Fatalf("%d calls, waits %v", len(calls.bodies), *waits)
	}
	for _, b := range calls.bodies[1:] {
		if b["request_id"] != calls.bodies[0]["request_id"] || b["data"] != calls.bodies[0]["data"] {
			t.Fatalf("a repeat differs: %v", b)
		}
	}
}

func TestKVPutSaysWhenTheWriteIsNotConfirmed(t *testing.T) {
	f, ta, _ := kvApp(t)
	calls := serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) { kvAnswer(w, 503, `{}`) })
	ta.stdin = strings.NewReader(secretValue)
	if code := ta.do("kv", "put", "dev", "a"); code != 1 || !strings.Contains(ta.err.String(), "not confirmed") {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if len(calls.methods) != len(kvPauses)+1 {
		t.Fatalf("%d calls", len(calls.methods))
	}
	// A refusal after an attempt that may have stored the value still says so.
	serveKV(f, func(n int, _ string, _ map[string]any, w http.ResponseWriter) {
		kvAnswer(w, []int{503, 401}[min(n, 1)], `{}`)
	})
	ta.stdin = strings.NewReader(secretValue)
	if code := ta.do("kv", "put", "dev", "a"); code != 3 || !strings.Contains(ta.err.String(), "not confirmed") {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
}

func TestKVRefusalsAreInPlainWordsAndNotSentAgain(t *testing.T) {
	f, ta, _ := kvApp(t)
	for name, c := range map[string]struct {
		status int
		body   string
		code   int
		words  string
	}{
		"cas":     {400, `{"code":"failed_precondition","message":"SECRET-VALUE"}`, 3, "--cas"},
		"invalid": {400, `{"code":"invalid_argument"}`, 3, "check the store"},
		"token":   {401, `{}`, 3, "sluis login"},
		"denied":  {403, `SECRET-VALUE`, 3, "not allowed"},
		"absent":  {404, `{}`, 1, "not found"},
		"unbuilt": {501, `{}`, 1, "does not serve"},
		"server":  {500, `SECRET-VALUE`, 1, "answered 500"},
		"moved":   {307, ``, 1, "answered 307"},
	} {
		calls := serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) { kvAnswer(w, c.status, c.body) })
		ta.stdin = strings.NewReader(secretValue)
		code := ta.do("kv", "put", "dev", "a")
		if code != c.code || !strings.Contains(ta.err.String(), c.words) || len(calls.methods) != 1 ||
			strings.Contains(ta.err.String(), "SECRET-VALUE") || ta.out.Len() != 0 {
			t.Errorf("%s: exit = %d, %d calls, stderr %q", name, code, len(calls.methods), ta.err.String())
		}
	}
	// A read is not sent again.
	calls := serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) { kvAnswer(w, 503, `{}`) })
	if code := ta.do("kv", "get", "dev", "a"); code != 1 || len(calls.methods) != 1 {
		t.Fatalf("exit = %d, %d calls", code, len(calls.methods))
	}
}

// verifies: REQ-KV-032
func TestKVGetPrintsTheValue(t *testing.T) {
	f, ta, _ := kvApp(t)
	calls := serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) {
		kvAnswer(w, 200, `{"data":"`+base64.StdEncoding.EncodeToString([]byte(`{"a": "b"}`))+
			`","info":{"version":"2"},"customMetadata":{"owner":"x"},"later":1}`)
	})
	if code := ta.do("kv", "get", "dev", "a/b", "--version", "2"); code != 0 || ta.out.String() != `{"a": "b"}`+"\n" {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
	if b := calls.bodies[0]; calls.methods[0] != "Get" || b["store"] != "dev" || b["path"] != "a/b" || b["version"] != "2" {
		t.Fatalf("call = %v %v", calls.methods, b)
	}
	if code := ta.do("kv", "get", "dev", "a/b", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	kv := ta.object(t)["kv"].(map[string]any)
	if kv["data"].(map[string]any)["a"] != "b" || kv["version"] != float64(2) || kv["custom_metadata"].(map[string]any)["owner"] != "x" {
		t.Fatalf("kv = %v", kv)
	}
	for _, args := range [][]string{{"kv", "get", "dev"}, {"kv", "get", "dev", "a", "--version", "0"}, {"kv", "delete", "dev", "a"}, {"kv"}} {
		if code := ta.do(args...); code != 2 {
			t.Errorf("%q: exit = %d", args, code)
		}
	}
}

func TestKVListFollowsThePages(t *testing.T) {
	f, ta, _ := kvApp(t)
	calls := serveKV(f, func(n int, _ string, _ map[string]any, w http.ResponseWriter) {
		if n%2 == 0 {
			kvAnswer(w, 200, `{"names":["a","b/"],"nextPageToken":"AQID"}`)
			return
		}
		kvAnswer(w, 200, `{"names":["c"]}`)
	})
	if code := ta.do("kv", "list", "dev", "apps/"); code != 0 || ta.out.String() != "a\nb/\nc\n" {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
	if calls.bodies[0]["folder"] != "apps" || calls.bodies[0]["page_token"] != nil || calls.bodies[1]["page_token"] != "AQID" {
		t.Fatalf("bodies = %v", calls.bodies)
	}
	if code := ta.do("kv", "list", "dev", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	kv := ta.object(t)["kv"].(map[string]any)
	if kv["folder"] != "" || len(kv["names"].([]any)) != 3 {
		t.Fatalf("kv = %v", kv)
	}
}

func TestKVMetadataPrintsTheVersionTable(t *testing.T) {
	f, ta, _ := kvApp(t)
	serveKV(f, func(_ int, _ string, _ map[string]any, w http.ResponseWriter) {
		kvAnswer(w, 200, `{"metadata":{"currentVersion":"2","oldestVersion":"1","createdAt":"2026-01-02T03:04:05Z",
			"casRequired":true,"deleteVersionAfter":"3600s","customMetadata":{"note":"\u001b[31m"},"etag":"e1",
			"versions":[{"version":"1","state":"VERSION_STATE_DELETED","createdAt":"2026-01-02T03:04:05Z",
			"deletedAt":"2026-01-03T00:00:00Z"},{"version":"2","state":"VERSION_STATE_LIVE"}]}}`)
	})
	if code := ta.do("kv", "metadata", "dev", "a"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	for _, want := range []string{
		"current_version: 2", "cas_required: true", "delete_version_after: 1h0m0s", `custom_metadata: "note"="\x1b[31m"`,
		"1 deleted 2026-01-02T03:04:05Z deleted_at 2026-01-03T00:00:00Z", "2 live",
	} {
		if !strings.Contains(ta.out.String(), want) {
			t.Errorf("stdout has no %q:\n%s", want, ta.out.String())
		}
	}
	if code := ta.do("kv", "metadata", "dev", "a", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	m := ta.object(t)["kv"].(map[string]any)["metadata"].(map[string]any)
	if m["current_version"] != "2" || m["etag"] != "e1" {
		t.Fatalf("metadata = %v", m)
	}
}

func TestKVNeedsASignIn(t *testing.T) {
	ta := newTestApp(t)
	ta.stdin = strings.NewReader(secretValue)
	if code := ta.do("kv", "put", "dev", "a"); code != 3 || ta.out.Len() != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
}
