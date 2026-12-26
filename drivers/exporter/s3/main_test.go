//go:build sluis_test

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	blobv1alpha1 "atoom.id/blob/gen/atoom/blob/v1alpha1"
	"atoom.id/blob/gen/atoom/blob/v1alpha1/blobv1alpha1connect"
	"atoom.id/common/refusal"

	"sluis.id/kits/go/rpc"
)

// The driver's own behaviour is tested in atoom (atoom.id/blob/s3). These tests run sluis's host over a real socket, with the
// AWS SDK's default chain (AWS_CONFIG_FILE with a credential_process), against a small S3 server in this process.

const (
	testBucket  = "example-bucket"
	accessKey   = "AKIDEXAMPLEONLYNOTREAL"
	secretKey   = "test-secret-key-that-no-log-may-hold"
	sessionToke = "test-session-token-that-no-log-may-hold"
)

// fakeS3 is the part of S3 the driver uses: path style, one bucket, If-None-Match and the checksum header.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    []http.Header
	auth    []string
	// status, when not 0, answers every request with this status and the S3 error code.
	status int
	code   string
}

func s3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<Error><Code>%s</Code><Message>X-Amz-Signature=in-a-server-message</Message></Error>", code)
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	if f.status != 0 {
		s3Error(w, f.status, f.code)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/"+testBucket)
	key = strings.TrimPrefix(key, "/")
	switch {
	case r.Method == http.MethodPut:
		f.puts = append(f.puts, r.Header.Clone())
		sum := sha256.Sum256(body)
		if r.Header.Get("X-Amz-Checksum-Sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
			s3Error(w, http.StatusBadRequest, "BadDigest")
			return
		}
		if _, ok := f.objects[key]; ok && r.Header.Get("If-None-Match") == "*" {
			s3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		f.objects[key] = body
		w.Header().Set("ETag", `"x"`)
	case r.URL.Query().Get("list-type") == "2":
		type content struct{ Key string }
		var res struct {
			XMLName  xml.Name `xml:"ListBucketResult"`
			Contents []content
		}
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, r.URL.Query().Get("prefix")) {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			res.Contents = append(res.Contents, content{Key: k})
		}
		_ = xml.NewEncoder(w).Encode(res)
	case r.Method == http.MethodGet:
		data, ok := f.objects[key]
		if !ok {
			s3Error(w, http.StatusNotFound, "NoSuchKey")
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
	default:
		s3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func (f *fakeS3) set(status int, code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.code = status, code
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// logs captures every line of the process.
func logs(t *testing.T) *syncBuffer {
	t.Helper()
	b := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return b
}

// awsFiles writes an AWS config file whose credentials come from a credential_process, as on a node, and points the SDK at it.
func awsFiles(t *testing.T, process string) {
	t.Helper()
	dir := t.TempDir()
	if process == "" {
		answer := filepath.Join(dir, "answer.json")
		body := fmt.Sprintf(`{"Version":1,"AccessKeyId":%q,"SecretAccessKey":%q,"SessionToken":%q}`, accessKey, secretKey, sessionToke)
		if err := os.WriteFile(answer, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		process = "cat " + answer
	}
	file := filepath.Join(dir, "config")
	if err := os.WriteFile(file, []byte("[default]\ncredential_process = "+process+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_ENDPOINT_URL",
		"AWS_ENDPOINT_URL_S3", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"} {
		t.Setenv(v, "")
	}
	t.Setenv("AWS_CONFIG_FILE", file)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", os.DevNull)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
}

// asSelf names the uid of the test process: the registry's pinned uids do not apply to an ordinary user.
func asSelf(caller string) rpc.NameResolver {
	self := uint32(os.Getuid()) //nolint:gosec // a uid is non-negative
	return func(uid uint32) (string, uint32, bool) { return caller, 0, uid == self }
}

// shortDir returns a short directory: a Unix socket path holds about 108 bytes.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func waitSocket(t *testing.T, socket string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; {
		if fi, err := os.Lstat(socket); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the socket did not appear")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func dial(socket string) blobv1alpha1connect.BlobServiceClient {
	hc, url := rpc.Dial(socket)
	return blobv1alpha1connect.NewBlobServiceClient(hc, url, rpc.ClientOptions(rpc.WithReadMax(messageMax))...)
}

// start serves the driver as the host does, with the test process as caller, against a new fake S3.
func start(t *testing.T, caller string) (blobv1alpha1connect.BlobServiceClient, *fakeS3, string) {
	t.Helper()
	fake := &fakeS3{objects: map[string][]byte{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	socket := filepath.Join(shortDir(t), "blob.sock")
	cfg := rpc.WithNameResolver(serverConfig("test", socket, 0), asSelf(caller))
	o := options{bucket: testBucket, region: "eu-west-1", prefix: "node/", endpoint: server.URL}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runDriver(ctx, o, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("run did not return")
		}
	})
	waitSocket(t, socket)
	return dial(socket), fake, socket
}

func create(c blobv1alpha1connect.BlobServiceClient, path string, data []byte) error {
	_, err := c.Create(context.Background(), connect.NewRequest(&blobv1alpha1.CreateRequest{Path: path, Data: data}))
	return err
}

func refusedAs(t *testing.T, err error, code connect.Code, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error; want %v/%s", code, reason)
	}
	got, _ := refusal.Reason(err)
	if connect.CodeOf(err) != code || got != reason {
		t.Fatalf("%v (%q); want %v/%s", err, got, code, reason)
	}
}

// The smoke test of this host: an object is written once through the wire, signed with the credentials of the credential
// process, with the checksum and the condition on the request; then it is read and listed, and nothing overwrites it.
func TestAtoomDriverSmokeAnObjectIsWrittenOnceAndNeverRewritten(t *testing.T) {
	awsFiles(t, "")
	c, fake, _ := start(t, "exporter")
	if err := create(c, "archive/a", []byte("x")); err != nil {
		t.Fatal(err)
	}
	refusedAs(t, create(c, "archive/a", []byte("y")), connect.CodeAlreadyExists, "taken")
	_, err := c.Put(context.Background(), connect.NewRequest(&blobv1alpha1.PutRequest{Path: "archive/a", Data: []byte("z")}))
	refusedAs(t, err, connect.CodePermissionDenied, "rule")

	got, err := c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "archive/a"}))
	if err != nil || string(got.Msg.GetData()) != "x" {
		t.Fatalf("get: %v, %v", got, err)
	}
	_, err = c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "archive/none"}))
	refusedAs(t, err, connect.CodeNotFound, "absent")
	list, err := c.List(context.Background(), connect.NewRequest(&blobv1alpha1.BlobListRequest{Prefix: "archive/"}))
	if err != nil || !slices.Equal(list.Msg.GetPaths(), []string{"archive/a"}) {
		t.Fatalf("list: %v, %v", list, err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if string(fake.objects["node/archive/a"]) != "x" {
		t.Fatalf("the objects are %v", fake.objects)
	}
	if len(fake.puts) != 2 {
		t.Fatalf("%d puts reached the server; want 2", len(fake.puts))
	}
	for _, h := range fake.puts {
		sum := h.Get("X-Amz-Checksum-Sha256")
		if h.Get("If-None-Match") != "*" || sum == "" {
			t.Fatalf("a put without If-None-Match or the checksum: %v", h)
		}
	}
	if !strings.Contains(fake.auth[0], "Credential="+accessKey+"/") {
		t.Fatal("the request is not signed with the credentials of the credential process")
	}
}

// The largest archive goes through in one message and back; a larger object and a larger message are refused and nothing is written.
func TestTheLargestArchiveIsTakenAndALargerOneIsNot(t *testing.T) {
	awsFiles(t, "")
	c, fake, _ := start(t, "exporter")
	if err := create(c, "largest", make([]byte, objectMax)); err != nil {
		t.Fatal(err)
	}
	got, err := c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "largest"}))
	if err != nil || len(got.Msg.GetData()) != objectMax {
		t.Fatalf("get: %v", err)
	}
	refusedAs(t, create(c, "over", make([]byte, objectMax+1)), connect.CodeInvalidArgument, "bound")
	if err := create(c, "larger", make([]byte, messageMax+1)); err == nil {
		t.Fatal("a message over the limit was taken")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.puts) != 1 {
		t.Fatalf("%d puts reached the server; want 1", len(fake.puts))
	}
}

func TestACallerThatIsNotTheOwnerIsRefused(t *testing.T) {
	awsFiles(t, "")
	c, fake, _ := start(t, "writer")
	if code := connect.CodeOf(create(c, "a", []byte("x"))); code != connect.CodePermissionDenied {
		t.Fatalf("a caller named writer: %v", code)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.auth) != 0 {
		t.Fatal("a refused caller reached S3")
	}
}

func TestSocketModeAndTheGroup(t *testing.T) {
	awsFiles(t, "")
	_, _, socket := start(t, "exporter")
	fi, err := os.Stat(socket)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("err=%v mode=%v", err, fi.Mode())
	}
	if cfg := serverConfig("test", socket, 7); cfg.Mode != 0o660 || cfg.GID != 7 {
		t.Fatalf("with a group: %v %v", cfg.Mode, cfg.GID)
	}
}

// A refusal of S3, an outage and a credential process that fails are unavailable / engine for the caller, as atoom's driver maps them;
// no line of the journal holds a credential, a signature or an address with its query.
func TestAFailureIsUnavailableAndNoSecretIsLogged(t *testing.T) {
	for name, fail := range map[string]struct {
		process string
		status  int
		code    string
		line    string
	}{
		"refused":    {status: http.StatusForbidden, code: "AccessDenied", line: "status 403 AccessDenied"},
		"outage":     {status: http.StatusServiceUnavailable, code: "SlowDown", line: "status 503 SlowDown"},
		"no process": {process: "sh -c 'echo " + secretKey + "; exit 1'", line: "credentials: the credential process failed"},
	} {
		t.Run(name, func(t *testing.T) {
			out := logs(t)
			awsFiles(t, fail.process)
			c, fake, _ := start(t, "exporter")
			fake.set(fail.status, fail.code)
			err := create(c, "a", []byte("x"))
			refusedAs(t, err, connect.CodeUnavailable, "engine")
			_, gerr := c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "a"}))
			refusedAs(t, gerr, connect.CodeUnavailable, "engine")
			said := out.String() + err.Error() + gerr.Error()
			if !strings.Contains(said, fail.line) {
				t.Errorf("the journal does not say %q: %s", fail.line, said)
			}
			for _, secret := range []string{secretKey, sessionToke, accessKey, "Signature=", "X-Amz-", "x-id="} {
				if strings.Contains(said, secret) {
					t.Errorf("%q is in the journal or the answer: %s", secret, said)
				}
			}
		})
	}
}

func TestAServerThatIsGoneIsUnavailable(t *testing.T) {
	out := logs(t)
	awsFiles(t, "")
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	svc, err := driver(context.Background(), options{bucket: testBucket, region: "eu-west-1", endpoint: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Create(context.Background(), connect.NewRequest(&blobv1alpha1.CreateRequest{Path: "a", Data: []byte("x")}))
	refusedAs(t, err, connect.CodeUnavailable, "engine")
	if said := out.String(); !strings.Contains(said, "network: the endpoint cannot be reached") || strings.Contains(said, "http://") {
		t.Fatalf("the journal: %s", said)
	}
}

func TestOptionsThatMakeNoDriverAreRefused(t *testing.T) {
	awsFiles(t, "")
	good := options{bucket: testBucket, region: "eu-west-1"}
	if _, err := driver(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*options){
		"no bucket":            func(o *options) { o.bucket = "" },
		"no region":            func(o *options) { o.region = "" },
		"a prefix":             func(o *options) { o.prefix = "no-slash" },
		"a plain endpoint":     func(o *options) { o.endpoint = "http://s3.example.com" },
		"an endpoint, a user":  func(o *options) { o.endpoint = "https://user:pass@s3.example.com" },
		"an endpoint, a query": func(o *options) { o.endpoint = "https://s3.example.com/?X-Amz-Signature=1" },
		"not a URL":            func(o *options) { o.endpoint = "s3.example.com" },
	} {
		o := good
		change(&o)
		if _, err := driver(context.Background(), o); err == nil {
			t.Errorf("%s: taken", name)
		} else if strings.Contains(err.Error(), "pass") {
			t.Errorf("%s: the refusal quotes the value: %v", name, err)
		}
	}
}

// The driver of the next test, alone in its process so that the peak it reads is its own. Without the variables it does nothing.
func TestTheDriverInItsOwnProcess(_ *testing.T) {
	socket, endpoint := os.Getenv("PORT_SOCK"), os.Getenv("PORT_ENDPOINT")
	if socket == "" || endpoint == "" {
		return
	}
	cfg := rpc.WithNameResolver(serverConfig("test", socket, 0), asSelf("exporter"))
	_ = runDriver(context.Background(), options{bucket: testBucket, region: "eu-west-1", endpoint: endpoint}, cfg)
}

// The unit of the driver has MemoryMax=128M, which the credential helper shares: one create and one read of the largest archive
// keep the driver below half of it.
func TestTheLargestArchiveStaysWithinTheMemoryOfTheUnit(t *testing.T) {
	awsFiles(t, "")
	server := httptest.NewServer(&fakeS3{objects: map[string][]byte{}})
	t.Cleanup(server.Close)
	socket := filepath.Join(shortDir(t), "blob.sock")
	child := exec.Command(os.Args[0], "-test.run=^TestTheDriverInItsOwnProcess$") //nolint:gosec // this test binary
	child.Env = append(os.Environ(), "PORT_SOCK="+socket, "PORT_ENDPOINT="+server.URL, "GOMEMLIMIT=24MiB")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	waitSocket(t, socket)
	c := dial(socket)
	if err := create(c, "largest", make([]byte, objectMax)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "largest"})); err != nil {
		t.Fatal(err)
	}
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", child.Process.Pid))
	if err != nil {
		t.Skipf("SKIP: no /proc: %v", err)
	}
	for _, l := range strings.Split(string(status), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "VmHWM:" {
			peak, _ := strconv.Atoi(f[1])
			t.Logf("the driver's peak: %d KiB", peak)
			// The race detector multiplies memory, so the figure means nothing under it.
			if !raceEnabled && peak > 64*1024 {
				t.Errorf("the peak was %d KiB", peak)
			}
		}
	}
}
