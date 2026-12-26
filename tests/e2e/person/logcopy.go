package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	blobv1alpha1 "atoom.id/blob/gen/atoom/blob/v1alpha1"
	"atoom.id/blob/gen/atoom/blob/v1alpha1/blobv1alpha1connect"

	"sluis.id/kits/go/rpc"
)

// The copy of the audit log, as the backup smoke proves it (ADR 0082, ADR 0090): the destination's folder is taken out of
// its volume and judged alone, and the driver over the writer's folder is asked to write.

// logSourceSocket is the read-only driver over the writer's blob folder, as exporter@ dials it.
const logSourceSocket = "/run/sluis/exporter/" + boundary + "/log-source.sock"

// headOf is the checkpoint a folder of a log is read at: the pointer `checkpoint`, or, where there is none (a copy holds
// no pointer), the largest of checkpoints/<size>.
func headOf(dir string) ([]byte, error) {
	head, err := os.ReadFile(filepath.Join(dir, "checkpoint")) //nolint:gosec // the copy of this run
	if !errors.Is(err, os.ErrNotExist) {
		return head, err
	}
	entries, rerr := os.ReadDir(filepath.Join(dir, "checkpoints"))
	if rerr != nil {
		return nil, err
	}
	largest := int64(-1)
	for _, e := range entries {
		if n, perr := strconv.ParseInt(e.Name(), 10, 64); perr == nil && n > largest {
			largest = n
		}
	}
	if largest < 0 {
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, "checkpoints", strconv.FormatInt(largest, 10))) //nolint:gosec // as above
}

// copiedLog waits until the copy holds the backup.completed of the archive with this digest, and judges the copy alone:
// no pointer is in it, and `sluis audit verify` passes on it with the log's public key.
func (c *config) copiedLog(ctx context.Context, dir string, from int64, sha384 string) error {
	root := filepath.Join(dir, "copy")
	log := filepath.Join(root, "audit", "main")
	started := time.Now()
	last := errors.New("the copy holds no checkpoint")
	for {
		if err := os.RemoveAll(root); err != nil {
			return err
		}
		if err := os.MkdirAll(log, 0o755); err != nil { //nolint:gosec // the indexer's uid must enter the copy
			return err
		}
		err := c.copyVolume("state-log-copy", "/blob", "driver-exporter-fs", root)
		if err != nil {
			return err
		}
		if _, err := headOf(log); err == nil {
			ev, err := c.events(log, from)
			switch {
			case err != nil:
				last = err
			case completed(ev, sha384):
				return c.judgeCopy(root, log, time.Since(started))
			default:
				last = fmt.Errorf("the copy (%d entries) holds no backup.completed of the archive", ev.Size)
			}
		}
		if time.Since(started) > backupWait || ctx.Err() != nil {
			return fmt.Errorf("within %s: %w", backupWait, last)
		}
		time.Sleep(2 * time.Second)
	}
}

func completed(ev *eventsOut, sha384 string) bool {
	for _, r := range ev.Records {
		if r.Event == "backup.completed" && r.SHA384 == sha384 {
			return true
		}
	}
	return false
}

func (c *config) judgeCopy(root, log string, waited time.Duration) error {
	for _, pointer := range []string{filepath.Join(log, "checkpoint"), filepath.Join(root, "state", "writer-state")} {
		if _, err := os.Stat(pointer); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the copy holds the pointer %s", strings.TrimPrefix(pointer, root))
		}
	}
	vk, err := c.verifierKey()
	if err != nil {
		return err
	}
	res, err := c.verify(vk, log)
	if err != nil {
		return fmt.Errorf("sluis audit verify of the copy: %w", err)
	}
	fmt.Printf("copy:          holds backup.completed of this archive (%s after it), no pointer\n", waited.Round(time.Second))
	fmt.Println("copy verify:  ", res)
	return nil
}

// sourceRefusesAWrite runs the step `log-source-write` in a container that is exporter@ to its drivers.
func (c *config) sourceRefusesAWrite(ctx context.Context) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	_, user, groups, err := c.container(ctx, "exporter")
	if err != nil {
		return err
	}
	a := []string{"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", user}
	for _, g := range groups {
		a = append(a, "--group-add", g)
	}
	a = append(a, "-v", c.project+"_drv-exporter:/run/sluis/exporter/"+boundary+":ro", "-v", self+":/person:ro",
		"--entrypoint", "/person", c.image(), "step", "log-source-write")
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", a...) //nolint:gosec // G204: the arguments are built here from the container and the registry
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("step log-source-write: %s", firstLine(stderr.String()))
	}
	var code string
	if err := json.Unmarshal(stdout.Bytes(), &code); err != nil {
		return err
	}
	fmt.Println("log source:    lists the log and refuses a write:", code)
	return nil
}

// stepLogSourceWrite lists the log through the read-only driver, which shows that it answers, then asks it to create an
// object, and prints the code of the refusal.
func stepLogSourceWrite() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	hc, url := rpc.Dial(logSourceSocket)
	client := blobv1alpha1connect.NewBlobServiceClient(hc, url, rpc.ClientOptions()...)
	listed, err := client.List(ctx, connect.NewRequest(&blobv1alpha1.BlobListRequest{Prefix: "audit/main/checkpoints/"}))
	if err != nil {
		return describe("blob List", err)
	}
	if len(listed.Msg.GetPaths()) == 0 {
		return errors.New("the read-only driver lists no checkpoint of the log")
	}
	_, err = client.Create(ctx, connect.NewRequest(&blobv1alpha1.CreateRequest{Path: "quarantine/backup-smoke", Data: []byte("x")}))
	switch code := connect.CodeOf(err); {
	case err == nil:
		return errors.New("the read-only driver took a write into the writer's folder")
	case code == connect.CodeUnavailable || code == connect.CodeDeadlineExceeded || code == connect.CodeUnknown:
		return describe("blob Create", err)
	default:
		return json.NewEncoder(os.Stdout).Encode(code.String())
	}
}
