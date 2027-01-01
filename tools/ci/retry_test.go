package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The tests of retry.sh, with stand-ins for docker and dnf that count their runs.

const noPause = "0 0 0 0"

// failing is a stand-in that says `message` and ends with 1 in its first `failures` runs. `docker image inspect` says that no
// image is here and `dnf clean` succeeds; neither counts.
func failing(t *testing.T, name, message string, failures int) (dir string, runs func() int) {
	t.Helper()
	dir = t.TempDir()
	stub := `#!/usr/bin/env bash
case "$1 ${2-}" in 'image inspect') exit 1 ;; 'clean all') exit 0 ;; esac
echo x >>"$STUB/runs"
if [ "$(wc -l <"$STUB/runs")" -le ` + strconv.Itoa(failures) + ` ]; then echo "` + message + `" >&2; exit 1; fi
echo done
`
	if err := os.WriteFile(filepath.Join(dir, name), []byte(stub), 0o700); err != nil { //nolint:gosec // the test runs it
		t.Fatal(err)
	}
	return dir, func() int {
		b, err := os.ReadFile(filepath.Join(dir, "runs")) //nolint:gosec // a test file
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(b), "\n")
	}
}

func retrySh(dir string, args ...string) (string, error) {
	c := exec.Command("bash", append([]string{"retry.sh"}, args...)...) //nolint:gosec // the script of this directory
	c.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "STUB="+dir, "RETRY_PAUSES="+noPause, "RETRY_REPOS_DIR="+dir)
	out, err := c.CombinedOutput()
	return string(out), err
}

func TestRetry(t *testing.T) {
	const digest = "sha256:" + "0000000000000000000000000000000000000000000000000000000000000000"
	for _, command := range []struct {
		name string
		args []string
	}{
		{"docker", []string{"docker", "pull", "example@" + digest}},
		{"docker", []string{"retry_pull", "example@" + digest}},
		{"dnf", []string{"dnf_try", "dnf", "-y", "install", "nftables"}},
	} {
		t.Run(command.args[0]+" that fails twice", func(t *testing.T) {
			dir, runs := failing(t, command.name, "connection reset by peer", 2)
			out, err := retrySh(dir, command.args...)
			if err != nil || runs() != 3 || !strings.Contains(out, "done") {
				t.Fatalf("err %v, %d runs: %s", err, runs(), out)
			}
		})
		// A wrong digest looks the same to retry: five tries, then its status and its own message.
		for _, message := range []string{"connection reset by peer", "failed to verify digest: " + digest} {
			t.Run(command.args[0]+" that always says "+message[:16], func(t *testing.T) {
				dir, runs := failing(t, command.name, message, 99)
				out, err := retrySh(dir, command.args...)
				if err == nil || runs() != 5 || !strings.Contains(out, message) || !strings.Contains(out, "failed 5 times") {
					t.Fatalf("err %v, %d runs: %s", err, runs(), out)
				}
			})
		}
	}
}

// Where dnf names the mirror list, the Rocky repositories get the download host as their baseurl, with gpgcheck as it was.
func TestRetryRockyFallback(t *testing.T) {
	const repo = `[baseos]
mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=BaseOS-$releasever$rltype
#baseurl=http://dl.rockylinux.org/$contentdir/$releasever/BaseOS/$basearch/os/
gpgcheck=1
`
	const direct = `[baseos]
#mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=BaseOS-$releasever$rltype
baseurl=https://dl.rockylinux.org/$contentdir/$releasever/BaseOS/$basearch/os/
gpgcheck=1
`
	for message, want := range map[string]string{
		"Cannot prepare internal mirrorlist: No URLs in mirrorlist": direct,
		"Unable to find a match: no-such-package":                   repo,
	} {
		dir, _ := failing(t, "dnf", message, 1)
		file := filepath.Join(dir, "rocky.repo")
		if err := os.WriteFile(file, []byte(repo), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := retrySh(dir, "dnf_try", "dnf", "-y", "install", "nftables"); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		got, err := os.ReadFile(file) //nolint:gosec // a test file
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("after %q the file is\n%s", message, got)
		}
	}
}
