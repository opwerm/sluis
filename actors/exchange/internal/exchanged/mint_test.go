//go:build sluis_test

package exchanged_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
	integrationv2alpha1 "sluis.id/gen/go/sluis/integration/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

const keySecret = "the-secret-of-a-short-lived-key"

func shortKey(life time.Duration) *integrationv2alpha1.MintResponse {
	return &integrationv2alpha1.MintResponse{
		AccessKeyId: "parent-key-id", SecretAccessKey: keySecret, SessionToken: "session-token-of-the-key", ExpiresAt: timestamppb.New(t0.Add(life)),
	}
}

func (e *env) askKey(target, authorization string) (*typev2alpha1.HttpReply, error) {
	res, err := e.client.Key(context.Background(), connect.NewRequest(&exchangev2alpha1.KeyRequest{Target: target, Authorization: authorization}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// verifies: REQ-EXCH-044
func TestAProgramGetsAKeyInTheFormThatEveryAWSSDKReads(t *testing.T) {
	c := newCluster(t)
	e := newEnv(t, envOptions{trust: c.trust()})
	e.minter.res = shortKey(time.Hour)
	token := c.sign(t, "k1", k8sClaims(nil))
	r, err := e.askKey("build-cache", token)
	if err != nil {
		t.Fatal(err)
	}
	if r.GetStatus() != 200 {
		t.Fatalf("status = %d (%s)", r.GetStatus(), r.GetBody())
	}
	got, want := body(t, r), map[string]any{
		"AccessKeyId": "parent-key-id", "SecretAccessKey": keySecret, "Token": "session-token-of-the-key", "Expiration": "2026-11-04T13:00:00Z",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("the body has %d members, want %d", len(got), len(want))
	}
	noStore := false
	for _, h := range r.GetHeaders() {
		noStore = noStore || (h.GetName() == "Cache-Control" && h.GetValue() == "no-store")
	}
	if !noStore {
		t.Error("a cache may keep the key")
	}

	// policy gets the facts of the verified token and nothing about a person; the adapter gets the sealed grant and the target.
	q := &policyv2alpha1.DecideRequest{
		Action:   "credential.mint",
		Resource: &policyv2alpha1.EntityRef{Type: "MintTarget", Id: "build-cache"},
		Workload: &policyv2alpha1.WorkloadFacts{Cluster: "main", Namespace: "storage", ServiceAccount: "backups"},
	}
	if reqs := e.policy.requests(); len(reqs) != 1 || !proto.Equal(reqs[0], q) {
		t.Errorf("policy was asked %v", reqs)
	}
	if m := e.minter.reqs; len(m) != 1 || string(m[0].GetSealedGrant()) != "sealed-grant" || m[0].GetTarget() != "build-cache" {
		t.Errorf("the adapter was asked %v", m)
	}

	rec := e.lastRecord()
	for path, want := range map[string]any{
		"metadata.event_code": "exchange.key", "unmapped.sluis.workload.id": backupsID,
		"unmapped.sluis.key.target": "build-cache", "unmapped.sluis.key.expires_at": float64(t0.Add(time.Hour).Unix()),
	} {
		if got := get(rec, strings.Split(path, ".")...); got != want {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	}
	b, _ := json.Marshal(rec)
	for _, secret := range []string{keySecret, "session-token-of-the-key", "sealed-grant", token} {
		if strings.Contains(string(b), secret) {
			t.Errorf("the record holds %q", secret)
		}
	}
}

// verifies: REQ-EXCH-044, REQ-EXCH-045
// Every refusal is one answer, so a program cannot learn which targets there are; the record says why.
func TestARefusedProgramLearnsNothingAndNoKeyIsMade(t *testing.T) {
	c, other := newCluster(t), newCluster(t)
	deny := func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d", Digest: "digest-1"}, nil
	}
	good := c.sign(t, "k1", k8sClaims(nil))
	first := ""
	for _, tc := range []struct {
		name, target, reason string
		token                func(*env) string
		deny                 bool
	}{
		{name: "policy says no", target: "build-cache", reason: "policy", deny: true},
		{name: "no name of a target", target: "../x", reason: "target"},
		{name: "no target", reason: "target"},
		{name: "no token", target: "build-cache", reason: "subject_token", token: func(*env) string { return "" }},
		{name: "a scheme before the token", target: "build-cache", reason: "signature", token: func(*env) string { return "Bearer " + good }},
		{name: "another key", target: "build-cache", reason: "signature", token: func(*env) string { return other.sign(t, "k1", k8sClaims(nil)) }},
		{name: "for another audience", target: "build-cache", reason: "token_audience", token: func(*env) string {
			return c.sign(t, "k1", k8sClaims(map[string]any{"aud": []string{"https://k8s.example.com"}}))
		}},
		{name: "a person's token", target: "build-cache", reason: "proof_kind", token: func(e *env) string { return e.mint(subjectClaims(nil)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{trust: c.trust()})
			e.minter.res = shortKey(time.Hour)
			if tc.deny {
				e.policy.decide = deny
			}
			token := good
			if tc.token != nil {
				token = tc.token(e)
			}
			r, err := e.askKey(tc.target, token)
			if err != nil {
				t.Fatal(err)
			}
			if r.GetStatus() != 403 {
				t.Errorf("status = %d", r.GetStatus())
			}
			if first == "" {
				first = string(r.GetBody())
			}
			if string(r.GetBody()) != first {
				t.Errorf("the answer is %s, and another refusal's %s", r.GetBody(), first)
			}
			rec := e.lastRecord()
			if get(rec, "metadata", "event_code") != "exchange.refused" || get(rec, "status_code") != tc.reason {
				t.Errorf("record = %v %v, want %s", get(rec, "metadata", "event_code"), get(rec, "status_code"), tc.reason)
			}
			if tc.target == "../x" && get(rec, "unmapped", "sluis", "key") != nil {
				t.Error("the record holds a text that is no name")
			}
			if len(e.minter.reqs) != 0 {
				t.Error("the adapter was asked for a key")
			}
			if !tc.deny && len(e.policy.requests()) != 0 {
				t.Error("policy was asked")
			}
		})
	}
}

// A dependency that does not answer, an answer that is no short-lived key and a fact that is not kept: no key leaves.
func TestNoKeyLeavesWhenAPartOfTheWayFails(t *testing.T) {
	c := newCluster(t)
	token := c.sign(t, "k1", k8sClaims(nil))
	with := func(change func(*integrationv2alpha1.MintResponse)) func(*env) {
		return func(e *env) { change(e.minter.res) }
	}
	for name, breakIt := range map[string]func(*env){
		"policy": func(e *env) {
			e.policy.decide = func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				return nil, refusal.New(connect.CodeUnavailable, "keys", "")
			}
		},
		"adapter":                   func(e *env) { e.minter.err = refusal.New(connect.CodeUnavailable, "store", "") },
		"adapter refuses the grant": func(e *env) { e.minter.err = refusal.New(connect.CodePermissionDenied, "grant", "") },
		"audit":                     func(e *env) { e.transport.fail = true },
		"no session token":          with(func(k *integrationv2alpha1.MintResponse) { k.SessionToken = "" }),
		"no secret":                 with(func(k *integrationv2alpha1.MintResponse) { k.SecretAccessKey = "" }),
		"no end":                    with(func(k *integrationv2alpha1.MintResponse) { k.ExpiresAt = nil }),
		"an end in the past":        with(func(k *integrationv2alpha1.MintResponse) { k.ExpiresAt = timestamppb.New(t0) }),
		"a life of a week":          with(func(k *integrationv2alpha1.MintResponse) { k.ExpiresAt = timestamppb.New(t0.Add(7 * 24 * time.Hour)) }),
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{trust: c.trust()})
			e.minter.res = shortKey(time.Hour)
			breakIt(e)
			r, err := e.askKey("build-cache", token)
			if connect.CodeOf(err) != connect.CodeUnavailable || r != nil {
				t.Errorf("answer = %v, %v, want unavailable", r, err)
			}
		})
	}
}

// The end of a key counts from policy's decision, so a clock that is a little behind sees a key of twelve hours as a little
// longer. A few seconds are not a fault; more are.
func TestAKeyOfTwelveHoursSurvivesASmallDifferenceOfClocks(t *testing.T) {
	c := newCluster(t)
	token := c.sign(t, "k1", k8sClaims(nil))
	for _, tc := range []struct {
		life time.Duration
		ok   bool
	}{
		{12 * time.Hour, true},
		{12*time.Hour + 5*time.Second, true},
		{12*time.Hour + 6*time.Second, false},
	} {
		e := newEnv(t, envOptions{trust: c.trust()})
		e.minter.res = shortKey(tc.life)
		r, err := e.askKey("build-cache", token)
		if tc.ok && (err != nil || r.GetStatus() != 200) {
			t.Errorf("a life of %v: %v, %v", tc.life, r, err)
		}
		if !tc.ok && (connect.CodeOf(err) != connect.CodeUnavailable || r != nil) {
			t.Errorf("a life of %v was passed on: %v, %v", tc.life, r, err)
		}
	}
}

// verifies: REQ-EXCH-050
// The limit of a caller is counted by the proven service account, after the token is checked and before policy is asked.
func TestAProgramThatAsksInALoopIsHeldBack(t *testing.T) {
	c := newCluster(t)
	e := newEnv(t, envOptions{trust: c.trust()})
	e.minter.res = shortKey(time.Hour)
	token := c.sign(t, "k1", k8sClaims(nil))
	ask := func(authorization string) *typev2alpha1.HttpReply {
		t.Helper()
		r, err := e.askKey("build-cache", authorization)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	// A token that is not good counts for nobody.
	for range 400 {
		if r := ask("no-token"); r.GetStatus() != 403 {
			t.Fatalf("status = %d", r.GetStatus())
		}
	}
	for i := range 300 {
		if r := ask(token); r.GetStatus() != 200 {
			t.Fatalf("request %d: status = %d", i+1, r.GetStatus())
		}
	}
	r := ask(token)
	after := ""
	for _, h := range r.GetHeaders() {
		if h.GetName() == "Retry-After" {
			after = h.GetValue()
		}
	}
	if r.GetStatus() != 429 || after != "1" {
		t.Fatalf("status = %d, Retry-After = %q", r.GetStatus(), after)
	}
	if n := len(e.policy.requests()); n != 300 {
		t.Errorf("policy was asked %d times", n)
	}
	rec := e.lastRecord()
	if got := get(rec, "metadata", "event_code"); got != "exchange.refused" {
		t.Errorf("event = %v", got)
	}
	if got := get(rec, "status_code"); got != "rate_limit" {
		t.Errorf("reason = %v", got)
	}
}
