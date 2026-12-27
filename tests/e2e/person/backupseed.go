package main

// What the backup smoke writes beyond a sign-in and a KV secret: an item of a second tenant, and a key revocation.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	"sluis.id/gen/go/sluis/policy/v2alpha1/policyv2alpha1connect"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/rpc"
)

// secondTenant is the tenant of the smoke's own item: the sign-ins of the run are all in the default tenant.
const secondTenant = "backup-smoke"

// secondTenantItem writes a person hold in a second tenant, as session writes it, from a container that is session to
// policy, key@ and store@. key@ makes the tenant's data key for it, so the tenant has a data key wrap too.
func (c *config) secondTenantItem(ctx context.Context) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	_, user, groups, err := c.container(ctx, "session")
	if err != nil {
		return err
	}
	a := []string{"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", user}
	for _, g := range groups {
		a = append(a, "--group-add", g)
	}
	a = append(a, "-v", c.project+"_run-policy:/run/sluis/policy:ro", "-v", c.project+"_run-store:/run/sluis/store:ro",
		"-v", c.project+"_key-session:/run/sluis/key/"+boundary+":ro", "-v", self+":/person:ro", "--entrypoint", "/person", c.image(),
		"step", "backup-second-tenant")
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", a...) //nolint:gosec // G204: the arguments are built here from the container and constants
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("step backup-second-tenant: %s", firstLine(stderr.String()))
	}
	return nil
}

// stepSecondTenant is that step: a grant from policy, a seal by key@, a create in store@.
func stepSecondTenant() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	const principal, client = "p-alice", "sluis-cli"
	hc, url := rpc.Dial("/run/sluis/policy/" + boundary + ".sock")
	pol := policyv2alpha1connect.NewPolicyServiceClient(hc, url, rpc.ClientOptions()...)
	decided, err := pol.Decide(ctx, connect.NewRequest(&policyv2alpha1.DecideRequest{
		Action:    "token.issue",
		Principal: &policyv2alpha1.EntityRef{Type: "Person", Id: principal},
		Resource:  &policyv2alpha1.EntityRef{Type: "Client", Id: client},
		Tenant:    secondTenant,
		Context:   &policyv2alpha1.Authentication{Amr: []string{"pwd", "mfa"}, AmrPresent: true, AuthAge: proto.Int64(60)},
		Person: &policyv2alpha1.PersonFacts{Subject: principal, Accounts: []string{"workforce/u-1001"}, State: "live",
			Org: secondTenant},
		Client:          &policyv2alpha1.ClientFacts{Id: client, Requires: []string{"dev:example-app:user"}, Kind: "public"},
		GrantStoreVerbs: []string{"create"},
		GrantKeyOps:     []string{"seal"},
	}))
	if err != nil {
		return describe("policy Decide", err)
	}
	grant := decided.Msg.GetSealedGrant()
	if decided.Msg.GetDecision() != policyv2alpha1.Decision_ALLOW || len(grant) == 0 {
		return errors.New("policy did not allow the decision the local config allows")
	}
	// The parts of an address are lower case.
	name := make([]byte, 12)
	if _, err := rand.Read(name); err != nil {
		return err
	}
	at := &typev2alpha1.Address{Kind: "person-hold", Tenant: secondTenant, Id: hex.EncodeToString(name)}
	hc, url = rpc.Dial("/run/sluis/key/" + boundary + "/key.sock")
	keys := keyv2alpha1connect.NewKeyServiceClient(hc, url, rpc.ClientOptions()...)
	sealed, err := keys.Seal(ctx, connect.NewRequest(&keyv2alpha1.SealRequest{Purpose: "data", Address: at,
		Plaintext: []byte("made by the backup smoke"), Grant: grant}))
	if err != nil {
		return describe("key Seal", err)
	}
	hc, url = rpc.Dial("/run/sluis/store/" + boundary + ".sock")
	st := storev2alpha1connect.NewStoreServiceClient(hc, url, rpc.ClientOptions()...)
	_, err = st.Write(ctx, connect.NewRequest(&storev2alpha1.WriteRequest{Grant: grant, Operations: []*storev2alpha1.Operation{
		{Verb: storev2alpha1.Verb_CREATE, Address: at, Value: sealed.Msg.GetEnvelope()},
	}}))
	if err != nil {
		return describe("store Write person-hold", err)
	}
	return nil
}

// revokeKey revokes a key that no component holds (a drill, as `just local-cli-smoke` does): the declaration is written
// by the CLI and delivered by root over key@'s admin socket. The command also looks for the key in the key sets, which a
// container with no network cannot, so it ends unconfirmed; what counts is that key@ took it and audited it.
func (c *config) revokeKey(ctx context.Context, dir string) error {
	kid, err := randomB64(32)
	if err != nil {
		return err
	}
	_, err = c.revokeKids(ctx, dir, "drill", kid)
	return err
}

// revokedKey is what key@ did with one key of a delivered declaration.
type revokedKey struct {
	Kid     string `json:"kid"`
	Already bool   `json:"already"`
}

// revokeKids writes the declaration that revokes kids and delivers it to key@, and returns what key@ says of each.
func (c *config) revokeKids(ctx context.Context, dir, reason string, kids ...string) ([]revokedKey, error) {
	declaration := filepath.Join(dir, "revoke.yaml")
	a := []string{"key", "revoke", "--boundary", boundary, "--reason", reason, "--allow-unknown", "--out", declaration}
	for _, kid := range kids {
		a = append(a, "--kid", kid)
	}
	out, err := exec.CommandContext(ctx, c.cli, a...).CombinedOutput() //nolint:gosec // the CLI of this build
	if err != nil {
		return nil, fmt.Errorf("sluis key revoke: %s", firstLine(string(out)))
	}
	// Root in the container has no capability to read another user's file.
	if err := os.Chmod(declaration, 0o644); err != nil { //nolint:gosec // a declaration names keys and no secret
		return nil, err
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE", //nolint:gosec // the arguments are built here
		"--security-opt", "no-new-privileges:true", "--user", "0:0", "-v", c.project+"_run-key:/run/sluis/key:ro", "-v", c.cli+":/sluis:ro",
		"-v", declaration+":/revoke.yaml:ro", "--entrypoint", "/sluis", c.image(), "key", "revoke", "--boundary", boundary,
		"--declaration", "/revoke.yaml", "--issuer", issuer, "--wait", "0", "--output", "json")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	var o struct {
		Revoke struct {
			Keys    []revokedKey `json:"keys"`
			Audited bool         `json:"audited"`
		} `json:"revoke"`
	}
	took := json.Unmarshal(stdout.Bytes(), &o) == nil && o.Revoke.Audited && len(o.Revoke.Keys) == len(kids)
	for _, k := range o.Revoke.Keys {
		took = took && slices.Contains(kids, k.Kid)
	}
	if !took {
		return nil, errors.Join(runErr, fmt.Errorf("sluis key revoke --declaration did not take the keys: %s",
			strings.TrimSpace(firstLine(stderr.String()+stdout.String()))))
	}
	return o.Revoke.Keys, nil
}
