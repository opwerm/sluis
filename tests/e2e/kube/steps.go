package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// boundGroup is the group the RBAC binding names: a grant alice holds (tests/installations/local/config/policy.cedar,
// "bind-alice-dev-admin"), which the tokens of the audience k8s:local carry.
const boundGroup = "dev:example-app:admin"

func (r *run) startCluster(ctx context.Context) error {
	kubectl, err := r.cluster.fetchKubectl(ctx, r.work)
	if err != nil {
		return err
	}
	r.kubectl = kubectl
	if err := r.cluster.start(ctx, r.work); err != nil {
		return err
	}
	fmt.Println("the API server is ready on " + r.cluster.url + ", anonymous access off, issuer " + issuer + " audience " + kubeAudience)
	return nil
}

func (r *run) bind(ctx context.Context) error {
	if err := r.cluster.bindRead(ctx, boundGroup); err != nil {
		return err
	}
	fmt.Println("the group " + boundGroup + " may get and list namespaces, and nothing else")
	return nil
}

// kube runs kubectl with the file `sluis kubeconfig` printed, and no other.
func (r *run) kube(ctx context.Context, args ...string) (output, error) {
	return r.command(ctx, r.kubectl, r.env("KUBECONFIG="+r.conf), append([]string{"--request-timeout=30s"}, args...)...)
}

// selfReview is the part of a SelfSubjectReview that `kubectl auth whoami -o json` prints.
type selfReview struct {
	Status struct {
		UserInfo struct {
			Username string   `json:"username"`
			Groups   []string `json:"groups"`
		} `json:"userInfo"`
	} `json:"status"`
}

func (r *run) whoami(ctx context.Context) error {
	printed, err := r.sluis(ctx, "kubeconfig", "--audience", kubeAudience, "--server", r.cluster.url,
		"--certificate-authority", r.cluster.caFile, "--name", "local")
	if err != nil {
		return err
	}
	r.conf = filepath.Join(r.work, "kubeconfig")
	if err := os.WriteFile(r.conf, []byte(printed+"\n"), 0o600); err != nil {
		return err
	}
	// The same cache entry that `sluis kube` will use: what the token says is what the API server must report.
	token, err := r.sluis(ctx, "token", "--audience", kubeAudience)
	if err != nil {
		return err
	}
	c, err := claims(token)
	if err != nil {
		return err
	}
	if c["iss"] != issuer || c["aud"] != kubeAudience {
		return fmt.Errorf("the token has iss %v and aud %v", c["iss"], c["aud"])
	}
	r.subject, _ = c["sub"].(string)
	list, _ := c["groups"].([]any)
	for _, g := range list {
		s, ok := g.(string)
		if !ok {
			return errors.New("the groups claim is not a list of strings")
		}
		r.groups = append(r.groups, s)
	}
	if r.subject == "" || !slices.Contains(r.groups, boundGroup) {
		return fmt.Errorf("the token has sub %q and groups %v, want a sub and %s", r.subject, r.groups, boundGroup)
	}

	// The API server reads the issuer's discovery document and keys after it starts, so the first calls may be refused.
	var o output
	deadline := time.Now().Add(time.Minute)
	for {
		if o, err = r.kube(ctx, "auth", "whoami", "-o", "json"); err != nil {
			return err
		}
		if o.code == 0 {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("kubectl auth whoami: exit %d: %s", o.code, cut(o.stderr))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	var got selfReview
	if err := json.Unmarshal([]byte(o.stdout), &got); err != nil {
		return fmt.Errorf("kubectl auth whoami: %w", err)
	}
	u := got.Status.UserInfo
	groups := slices.DeleteFunc(slices.Clone(u.Groups), func(g string) bool { return g == "system:authenticated" })
	slices.Sort(groups)
	want := slices.Sorted(slices.Values(r.groups))
	if u.Username != r.subject || !slices.Equal(groups, want) {
		return fmt.Errorf("the API server says user %q groups %v; the token says sub %q groups %v", u.Username, groups, r.subject, want)
	}
	fmt.Printf("username: %s (the token's sub)\ngroups:   %v (the token's groups), and system:authenticated\n", u.Username, groups)
	return nil
}

func (r *run) allowedRead(ctx context.Context) error {
	o, err := r.kube(ctx, "get", "namespaces", "-o", "name")
	if err != nil {
		return err
	}
	if o.code != 0 || !strings.Contains(o.stdout, "namespace/default") {
		return fmt.Errorf("kubectl get namespaces: exit %d: %s", o.code, cut(o.stderr))
	}
	fmt.Println("kubectl get namespaces lists namespace/default")
	return nil
}

func (r *run) forbiddenRead(ctx context.Context) error {
	o, err := r.kube(ctx, "get", "secrets", "--namespace", "default", "-v=6")
	if err != nil {
		return err
	}
	// -v=6 logs the URL and the status of each request, and no header.
	if o.code == 0 || !strings.Contains(o.stderr, "403 Forbidden") || !strings.Contains(o.stderr, "Error from server (Forbidden)") {
		return fmt.Errorf("kubectl get secrets: exit %d, want 403 Forbidden: %s", o.code, cut(o.stderr))
	}
	fmt.Println("kubectl get secrets: 403 Forbidden")
	return nil
}

// otherAudience sends the API server two tokens of the same sign-in: the cluster's (the control) and another
// audience's.
func (r *run) otherAudience(ctx context.Context) error {
	for _, t := range []struct {
		audience string
		want     int
	}{{kubeAudience, http.StatusOK}, {awsAudience, http.StatusUnauthorized}} {
		token, err := r.sluis(ctx, "token", "--audience", t.audience)
		if err != nil {
			return err
		}
		status, _, err := r.cluster.call(ctx, r.cluster.plain, http.MethodGet, "/api/v1/namespaces", token, "")
		if err != nil {
			return err
		}
		if status != t.want {
			return fmt.Errorf("a token for %s: the API server answered %d, want %d", t.audience, status, t.want)
		}
		fmt.Printf("a token for %-20s %d\n", t.audience+":", status)
	}
	return nil
}

// concurrentCalls is how many kubectl processes run at the same time.
const concurrentCalls = 8

// concurrent ends the cached access token and runs kubectl several times at once: each runs its own `sluis kube`, and
// the refresh token is single-use, so without the CLI's lock a second refresh would end the session.
func (r *run) concurrent(ctx context.Context) error {
	before, err := r.endAccessToken()
	if err != nil {
		return err
	}
	errs := make([]error, concurrentCalls)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o, err := r.kube(ctx, "get", "namespaces", "-o", "name")
			if err == nil && o.code != 0 {
				err = fmt.Errorf("exit %d: %s", o.code, cut(o.stderr))
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	after, err := r.endAccessToken()
	if err != nil {
		return err
	}
	if after == before {
		return errors.New("the refresh token did not change: no refresh ran")
	}
	// The issuer ends a session whose spent refresh token comes back, so one more refresh shows that none did.
	if err := r.allowedRead(ctx); err != nil {
		return fmt.Errorf("the refresh after the concurrent calls: %w", err)
	}
	fmt.Printf("%d concurrent calls worked, the refresh token rotated, and the session still refreshes\n", concurrentCalls)
	return nil
}

func (r *run) afterLogout(ctx context.Context) error {
	out, err := r.sluis(ctx, "logout", "--issuer", issuer)
	if err != nil {
		return err
	}
	fmt.Println(out)
	o, err := r.kube(ctx, "get", "namespaces", "-o", "name")
	if err != nil {
		return err
	}
	if o.code == 0 || o.stdout != "" || !strings.Contains(o.stderr, "cache.login") {
		return fmt.Errorf("kubectl after sluis logout: exit %d, want a failure that says cache.login: %s", o.code, cut(o.stderr))
	}
	fmt.Println("kubectl says:\n" + cut(o.stderr))
	return nil
}
