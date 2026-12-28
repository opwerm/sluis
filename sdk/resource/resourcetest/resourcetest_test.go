package resourcetest

import (
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
)

// The issuer is switched off, counts its calls and rotates its key.
//
// verifies: REQ-CLIENT-065
func TestTheIssuerCountsAndGoesDown(t *testing.T) {
	i := New(Options{})
	defer i.Close()
	get := func(path string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, i.URL()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := i.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if status, body := get("/.well-known/openid-configuration"); status != 200 || !strings.Contains(body, `"issuer":"`+i.URL()+`"`) {
		t.Errorf("discovery: %d %s", status, body)
	}
	if _, body := get("/jwks"); !strings.Contains(body, `"test-1"`) {
		t.Errorf("keys: %s", body)
	}
	i.Rotate()
	if _, body := get("/jwks"); !strings.Contains(body, `"test-2"`) || strings.Contains(body, `"test-1"`) {
		t.Errorf("keys after a rotation: %s", body)
	}
	i.SetDown(true)
	if status, _ := get("/jwks"); status != 503 {
		t.Errorf("down: %d", status)
	}
	if got := i.Calls(); got != (Calls{Discovery: 1, Keys: 3}) {
		t.Errorf("calls %+v", got)
	}
}

// A program that is no test panics at start when it links the package.
//
// verifies: REQ-CLIENT-065
func TestAProgramPanics(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "run", "./testdata/program").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "is for tests only") {
		t.Errorf("err %v: %s", err, out)
	}
}
