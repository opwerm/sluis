package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testRole      = "arn:aws:iam::123456789012:role/deployer"
	testSecretKey = "SECRET-ACCESS-KEY-VALUE"
	testSession   = "SESSION-TOKEN-VALUE"
)

// fakeSTS answers AssumeRoleWithWebIdentity. answer replaces the successful one.
type fakeSTS struct {
	srv    *httptest.Server
	answer func(w http.ResponseWriter, r *http.Request)

	mu    sync.Mutex
	forms []url.Values
	auth  []string
}

func newFakeSTS(t *testing.T) *fakeSTS {
	t.Helper()
	s := &fakeSTS{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Method != http.MethodPost {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.forms = append(s.forms, r.PostForm)
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		s.mu.Unlock()
		if s.answer != nil {
			s.answer(w, r)
			return
		}
		_, _ = io.WriteString(w, stsSuccess(time.Now().Add(time.Hour)))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func stsSuccess(until time.Time) string {
	return `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult>` +
		`<SubjectFromWebIdentityToken>alice</SubjectFromWebIdentityToken><Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId>` +
		`<SecretAccessKey>` + testSecretKey + `</SecretAccessKey><SessionToken>` + testSession + `</SessionToken>` +
		`<Expiration>` + until.UTC().Format(time.RFC3339) + `</Expiration></Credentials></AssumeRoleWithWebIdentityResult>` +
		`</AssumeRoleWithWebIdentityResponse>`
}

func awsArgs(endpoint string, extra ...string) []string {
	return append([]string{"aws", "--audience", "globex-app", "--role-arn", testRole, "--region", "eu-example-1", "--sts-endpoint", endpoint}, extra...)
}

// noSecret fails when text holds a token or a credential.
func noSecret(t *testing.T, text string) {
	t.Helper()
	for _, s := range []string{"exchanged-for-", "access-1", "refresh-1", testSecretKey, testSession, "SECRET-DETAIL"} {
		if strings.Contains(text, s) {
			t.Errorf("%q is in %q", s, text)
		}
	}
}

func TestAWSPrintsCredentialProcessOutput(t *testing.T) {
	_, ta := signedIn(t)
	s := newFakeSTS(t)
	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	s.answer = func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, stsSuccess(until)) }
	if code := ta.do(awsArgs(s.srv.URL, "--duration", "30m")...); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	want := `{"Version":1,"AccessKeyId":"ASIAEXAMPLE","SecretAccessKey":"` + testSecretKey + `","SessionToken":"` + testSession +
		`","Expiration":"` + until.Format(time.RFC3339) + `"}` + "\n"
	if ta.out.String() != want || ta.err.Len() != 0 {
		t.Fatalf("stdout = %q, stderr %q", ta.out.String(), ta.err.String())
	}
	got := s.forms[0]
	name := got.Get("RoleSessionName")
	if !regexp.MustCompile(`^[\w+=,.@-]{2,64}$`).MatchString(name) || strings.Contains(name, "alice") || name != roleSessionName("alice") {
		t.Fatalf("RoleSessionName = %q", name)
	}
	got.Del("RoleSessionName")
	// Nothing else is sent: no session tags, no policy, and no signature.
	form := url.Values{
		"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"}, "RoleArn": {testRole},
		"WebIdentityToken": {"exchanged-for-globex-app"}, "DurationSeconds": {"1800"},
	}
	if got.Encode() != form.Encode() || s.auth[0] != "" {
		t.Fatalf("form = %v, Authorization %q", got, s.auth[0])
	}
	// The credentials are kept nowhere.
	for _, file := range cacheFiles(t, ta) {
		b, err := os.ReadFile(file) //nolint:gosec // a file of the test
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), testSecretKey) || strings.Contains(string(b), testSession) {
			t.Fatalf("%s holds a credential", file)
		}
	}
	if code := ta.do(awsArgs(s.srv.URL, "--output", "json")...); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if o := ta.object(t); o["command"] != "aws" || o["aws"].(map[string]any)["Version"] != float64(1) {
		t.Fatalf("object = %v", o)
	}
}

func TestAWSFailuresNameNoSecret(t *testing.T) {
	stsError := func(status int, code string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			// An answer that echoes the request must not reach the output.
			_, _ = fmt.Fprintf(w, "<ErrorResponse><Error><Code>%s</Code><Message>SECRET-DETAIL %s</Message></Error></ErrorResponse>", //nolint:gosec // G705: a test fixture
				code, r.PostForm.Get("WebIdentityToken"))
		}
	}
	for name, c := range map[string]struct {
		answer func(http.ResponseWriter, *http.Request)
		exit   int
		says   string
	}{
		"access denied":   {stsError(403, "AccessDenied"), 3, "aws.access_denied"},
		"invalid token":   {stsError(400, "InvalidIdentityToken"), 3, "aws.invalid_identity_token"},
		"expired token":   {stsError(400, "ExpiredTokenException"), 3, "aws.token_expired"},
		"an unknown code": {stsError(400, "SECRET-DETAIL"), 3, "aws.refused"},
		"issuer unread":   {stsError(400, "IDPCommunicationError"), 1, "could not read the issuer"},
		"throttled":       {stsError(400, "Throttling"), 1, "too many requests"},
		"unavailable":     {stsError(503, "ServiceUnavailable"), 1, "answered 503"},
		"not XML": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "SECRET-DETAIL")
		}, 1, "holds no credentials"},
		"no expiry ahead": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, stsSuccess(time.Now().Add(-time.Minute)))
		}, 1, "expiry"},
		"too large": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, stsSuccess(time.Now().Add(time.Hour))+strings.Repeat(" ", maxSTSBody))
		}, 1, "too large"},
	} {
		t.Run(name, func(t *testing.T) {
			_, ta := signedIn(t)
			s := newFakeSTS(t)
			s.answer = c.answer
			if code := ta.do(awsArgs(s.srv.URL, "--output", "json", "--log-level", "debug")...); code != c.exit || !strings.Contains(ta.out.String(), c.says) {
				t.Fatalf("exit = %d, want %d; stdout %q", code, c.exit, ta.out.String())
			}
			noSecret(t, ta.out.String()+ta.err.String())
			if code := ta.do(awsArgs(s.srv.URL)...); code != c.exit || ta.out.Len() != 0 {
				t.Fatalf("text: exit = %d, stdout %q", code, ta.out.String())
			}
			noSecret(t, ta.err.String())
		})
	}
}

func TestAWSFollowsNoRedirect(t *testing.T) {
	_, ta := signedIn(t)
	elsewhere := newFakeSTS(t)
	s := newFakeSTS(t)
	s.answer = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.srv.URL, http.StatusTemporaryRedirect)
	}
	// Even with a client that would follow one.
	ta.hc = &http.Client{}
	if code := ta.do(awsArgs(s.srv.URL)...); code != 1 || !strings.Contains(ta.err.String(), "307") {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if len(elsewhere.forms) != 0 {
		t.Fatal("the token followed a redirect")
	}
	noSecret(t, ta.out.String()+ta.err.String())
}

func TestAWSUnreachableEndpoint(t *testing.T) {
	_, ta := signedIn(t)
	s := newFakeSTS(t)
	s.srv.Close()
	if code := ta.do(awsArgs(s.srv.URL)...); code != 1 || ta.out.Len() != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	noSecret(t, ta.err.String())
}

type roundTripper func(*http.Request) (*http.Response, error)

func (r roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return r(req) }

func TestAWSCallsTheRegionalEndpoint(t *testing.T) {
	_, ta := signedIn(t)
	if code := ta.do("token", "--audience", "globex-app"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	var to string
	ta.hc = &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		to = r.URL.String()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(stsSuccess(time.Now().Add(time.Hour))))}, nil
	})}
	if code := ta.do("aws", "--audience", "globex-app", "--role-arn", testRole, "--region", "eu-example-1"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if to != "https://sts.eu-example-1.amazonaws.com/" {
		t.Fatalf("called %q", to)
	}
}

func TestAWSUsageAsksForNoToken(t *testing.T) {
	f, ta := signedIn(t)
	before := len(f.lastRequests())
	for name, args := range map[string][]string{
		"http off loopback":     awsArgs("http://sts.example.com"),
		"http on the name":      awsArgs("http://localhost:1"),
		"not a URL":             awsArgs("sts.example.com"),
		"a query":               awsArgs("https://sts.example.com/?a=b"),
		"credentials in URL":    awsArgs("https://a:b@sts.example.com"),
		"short duration":        awsArgs("https://sts.example.com", "--duration", "1m"),
		"long duration":         awsArgs("https://sts.example.com", "--duration", "13h"),
		"fraction of seconds":   awsArgs("https://sts.example.com", "--duration", "15m0.5s"),
		"not a role":            {"aws", "--audience", "globex-app", "--role-arn", "arn:aws:iam::123456789012:user/x", "--region", "eu-example-1"},
		"no role":               {"aws", "--audience", "globex-app", "--region", "eu-example-1"},
		"no region":             {"aws", "--audience", "globex-app", "--role-arn", testRole},
		"a host for the region": {"aws", "--audience", "globex-app", "--role-arn", testRole, "--region", "x.example.com/"},
		"no audience":           {"aws", "--role-arn", testRole, "--region", "eu-example-1"},
		"an argument":           awsArgs("https://sts.example.com", "extra"),
	} {
		if code := ta.do(args...); code != 2 || ta.out.Len() != 0 {
			t.Errorf("%s: exit = %d, stderr %q", name, code, ta.err.String())
		}
	}
	if len(f.lastRequests()) != before {
		t.Fatal("a usage error reached the issuer")
	}
}
