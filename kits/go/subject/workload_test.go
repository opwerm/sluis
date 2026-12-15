package subject_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/truvity/sluis/v2/kits/go/subject"
)

const (
	td      = "prod.example.com"
	account = "123456789012" // the documented placeholder of docs/contributing/public-content.md
	tenant  = "0a1b2c3d-0000-4000-8000-000000000001"
	princ   = "9f8e7d6c-0000-4000-8000-000000000002"
)

// Every builder is inverse to the parser: ParseWorkloadID(build(x)) is x.
//
// verifies: REQ-WORKLOAD-008
func TestParseIsInverseToEveryBuilder(t *testing.T) {
	for _, c := range []struct {
		name  string
		build func() (string, error)
		id    string
		want  subject.Workload
	}{
		{
			name:  "CI job",
			build: func() (string, error) { return subject.CIJobID(td, "Example-Org/app.v2") },
			id:    "spiffe://prod.example.com/ci/github/Example-Org/app.v2",
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadCI, Parts: []string{"github", "Example-Org", "app.v2"},
				Org: "Example-Org", Repo: "app.v2"},
		},
		{
			name:  "ServiceAccount",
			build: func() (string, error) { return subject.ServiceAccountID(td, "c1", "team-a", "api") },
			id:    "spiffe://prod.example.com/k8s/c1/ns/team-a/sa/api",
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadK8s, Parts: []string{"c1", "ns", "team-a", "sa", "api"},
				Cluster: "c1", Namespace: "team-a", ServiceAccount: "api"},
		},
		{
			name:  "ServiceAccount named like a fixed word",
			build: func() (string, error) { return subject.ServiceAccountID(td, "ns", "sa", "ns") },
			id:    "spiffe://prod.example.com/k8s/ns/ns/sa/sa/ns",
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadK8s, Parts: []string{"ns", "ns", "sa", "sa", "ns"},
				Cluster: "ns", Namespace: "sa", ServiceAccount: "ns"},
		},
		{
			name:  "AWS role, no path",
			build: func() (string, error) { return subject.AWSRoleID(td, account, "", "deployer") },
			id:    "spiffe://prod.example.com/aws/123456789012/role/deployer",
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadAWS, Parts: []string{account, "role", "deployer"},
				Account: account, RoleName: "deployer"},
		},
		{
			name:  "AWS role, path is a slash",
			build: func() (string, error) { return subject.AWSRoleID(td, account, "/", "deployer") },
			id:    "spiffe://prod.example.com/aws/123456789012/role/deployer",
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadAWS, Parts: []string{account, "role", "deployer"},
				Account: account, RoleName: "deployer"},
		},
		{
			name:  "AWS role, IAM path with both slashes",
			build: func() (string, error) { return subject.AWSRoleID(td, account, "/service/ci/", "Deployer") },
			id:    "spiffe://prod.example.com/aws/123456789012/role/service/ci/Deployer",
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadAWS, Parts: []string{account, "role", "service", "ci", "Deployer"},
				Account: account, RolePath: "service/ci", RoleName: "Deployer"},
		},
		{
			name:  "AWS role, path without slashes",
			build: func() (string, error) { return subject.AWSRoleID(td, account, "service/ci", "Deployer") },
			id:    "spiffe://prod.example.com/aws/123456789012/role/service/ci/Deployer",
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadAWS, Parts: []string{account, "role", "service", "ci", "Deployer"},
				Account: account, RolePath: "service/ci", RoleName: "Deployer"},
		},
		{
			name:  "AWS role, account spelled as given",
			build: func() (string, error) { return subject.AWSRoleID(td, "prod-account", "/", "r") },
			id:    "spiffe://prod.example.com/aws/prod-account/role/r",
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadAWS, Parts: []string{"prod-account", "role", "r"},
				Account: "prod-account", RoleName: "r"},
		},
		{
			name:  "AWS role named role, under a path named role",
			build: func() (string, error) { return subject.AWSRoleID(td, account, "/role/", "role") },
			id:    "spiffe://prod.example.com/aws/123456789012/role/role/role",
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadAWS, Parts: []string{account, "role", "role", "role"},
				Account: account, RolePath: "role", RoleName: "role"},
		},
		{
			name:  "Azure managed identity, lower case",
			build: func() (string, error) { return subject.AzureManagedIdentityID(td, tenant, princ) },
			id:    "spiffe://prod.example.com/azure/" + tenant + "/mi/" + princ,
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadAzure, Parts: []string{tenant, "mi", princ},
				TenantID: tenant, PrincipalID: princ},
		},
		{
			name: "Azure managed identity, upper-case input is written in lower case",
			build: func() (string, error) {
				return subject.AzureManagedIdentityID(td, strings.ToUpper(tenant), strings.ToUpper(princ))
			},
			id: "spiffe://prod.example.com/azure/" + tenant + "/mi/" + princ,
			want: subject.Workload{TrustDomain: td, Kind: subject.WorkloadAzure, Parts: []string{tenant, "mi", princ},
				TenantID: tenant, PrincipalID: princ},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			id, err := c.build()
			if err != nil {
				t.Fatal(err)
			}
			if id != c.id {
				t.Fatalf("built %q, want %q", id, c.id)
			}
			if kind, ok := subject.Classify(id); !ok || kind != subject.KindSPIFFE {
				t.Errorf("Classify(%q) = %q, %v", id, kind, ok)
			}
			got, err := subject.ParseWorkloadID(id)
			if err != nil {
				t.Fatalf("ParseWorkloadID(%q): %v", id, err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("ParseWorkloadID(%q) = %+v, want %+v", id, got, c.want)
			}
		})
	}
}

// The two kinds that no builder makes yet are read, and everything read from a built ID is read back from its parts.
//
// verifies: REQ-WORKLOAD-008
func TestParseReadsHostAndActor(t *testing.T) {
	for _, c := range []struct {
		id   string
		want subject.Workload
	}{
		{"spiffe://prod.example.com/host/node-1.lab",
			subject.Workload{TrustDomain: td, Kind: subject.WorkloadHost, Parts: []string{"node-1.lab"}, Host: "node-1.lab"}},
		{"spiffe://prod.example.com/sluis/ca",
			subject.Workload{TrustDomain: td, Kind: subject.WorkloadSluis, Parts: []string{"ca"}, Actor: "ca"}},
	} {
		got, err := subject.ParseWorkloadID(c.id)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParseWorkloadID(%q) = %+v, %v; want %+v", c.id, got, err, c.want)
		}
	}
}

// What the parser refuses, with the reason.
//
// verifies: REQ-WORKLOAD-008
func TestParseRefuses(t *testing.T) {
	// "spiffe://" + td + "/ci/github/o/" + repo is 2048 bytes when repo holds the rest.
	rest := 2048 - len("spiffe://"+td+"/ci/github/o/")
	atLimit := "spiffe://" + td + "/ci/github/o/" + strings.Repeat("r", rest)
	if _, err := subject.ParseWorkloadID(atLimit); err != nil || len(atLimit) != 2048 {
		t.Fatalf("an ID of 2048 bytes: %d bytes, %v", len(atLimit), err)
	}
	for _, c := range []struct {
		name string
		id   string
		want error
	}{
		{"no-cluster k8s form", "spiffe://prod.example.com/ns/a/sa/b", subject.ErrForm},
		{"k8s without the ns word", "spiffe://prod.example.com/k8s/c1/x/a/sa/b", subject.ErrForm},
		{"k8s without the sa word", "spiffe://prod.example.com/k8s/c1/ns/a/x/b", subject.ErrForm},
		{"k8s with a part short", "spiffe://prod.example.com/k8s/c1/ns/a/sa", subject.ErrForm},
		{"k8s with a part too many", "spiffe://prod.example.com/k8s/c1/ns/a/sa/b/c", subject.ErrForm},
		{"unknown kind", "spiffe://prod.example.com/gcp/proj/sa/x", subject.ErrForm},
		{"kind in upper case", "spiffe://prod.example.com/AWS/123456789012/role/r", subject.ErrForm},
		{"host with a part too many", "spiffe://prod.example.com/host/a/b", subject.ErrForm},
		{"sluis actor missing", "spiffe://prod.example.com/sluis", subject.ErrForm},
		{"ci with another provider", "spiffe://prod.example.com/ci/gitlab/o/r", subject.ErrForm},
		{"ci with no repo", "spiffe://prod.example.com/ci/github/o", subject.ErrForm},
		{"aws without the role word", "spiffe://prod.example.com/aws/123456789012/user/u", subject.ErrForm},
		{"aws with no name", "spiffe://prod.example.com/aws/123456789012/role", subject.ErrForm},
		{"azure without the mi word", "spiffe://prod.example.com/azure/" + tenant + "/sp/" + princ, subject.ErrForm},
		{"azure with a part short", "spiffe://prod.example.com/azure/" + tenant + "/mi", subject.ErrForm},
		{"azure upper-case tenant", "spiffe://prod.example.com/azure/" + strings.ToUpper(tenant) + "/mi/" + princ, subject.ErrForm},
		{"azure upper-case principal", "spiffe://prod.example.com/azure/" + tenant + "/mi/" + strings.ToUpper(princ), subject.ErrForm},
		{"trust domain in upper case", "spiffe://Prod.example.com/host/a", subject.ErrTrustDomain},
		{"trust domain with a port", "spiffe://prod.example.com:443/host/a", subject.ErrTrustDomain},
		{"trust domain empty", "spiffe:///host/a", subject.ErrTrustDomain},
		{"trust domain too long", "spiffe://" + strings.Repeat("a", 256) + "/host/a", subject.ErrTrustDomain},
		{"no path", "spiffe://prod.example.com", subject.ErrSegment},
		{"empty path", "spiffe://prod.example.com/", subject.ErrSegment},
		{"dot-dot segment", "spiffe://prod.example.com/host/..", subject.ErrSegment},
		{"dot segment", "spiffe://prod.example.com/host/./a", subject.ErrSegment},
		{"dot-dot in the middle", "spiffe://prod.example.com/k8s/c1/../ns/a/sa/b", subject.ErrSegment},
		{"empty segment", "spiffe://prod.example.com/k8s/c1/ns//sa/b", subject.ErrSegment},
		{"trailing slash", "spiffe://prod.example.com/host/a/", subject.ErrSegment},
		{"segment with a space", "spiffe://prod.example.com/host/a b", subject.ErrSegment},
		{"segment with a query", "spiffe://prod.example.com/host/a?x=1", subject.ErrSegment},
		{"segment with a percent escape", "spiffe://prod.example.com/host/a%2Fb", subject.ErrSegment},
		{"aws path with an empty part", "spiffe://prod.example.com/aws/123456789012/role/a//r", subject.ErrSegment},
		{"scheme http", "http://prod.example.com/host/a", subject.ErrScheme},
		{"scheme in upper case", "SPIFFE://prod.example.com/host/a", subject.ErrScheme},
		{"scheme with one slash", "spiffe:/prod.example.com/host/a", subject.ErrScheme},
		{"no scheme", "prod.example.com/host/a", subject.ErrScheme},
		{"empty", "", subject.ErrScheme},
		{"over 2048 bytes", atLimit + "r", subject.ErrLength},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := subject.ParseWorkloadID(c.id)
			if !errors.Is(err, c.want) {
				t.Errorf("ParseWorkloadID(%q) = %+v, %v; want %v", c.id, got, err, c.want)
			}
			if !reflect.DeepEqual(got, subject.Workload{}) {
				t.Errorf("a refused ID gave a value: %+v", got)
			}
		})
	}
}

// The builders refuse what the parser refuses: an input that no ID can carry gives no ID.
//
// verifies: REQ-WORKLOAD-008
func TestBuildersRefuse(t *testing.T) {
	long := strings.Repeat("r", 2048)
	for _, c := range []struct {
		name  string
		build func() (string, error)
		want  error
	}{
		{"aws bad trust domain", func() (string, error) { return subject.AWSRoleID("Prod", account, "/", "r") }, subject.ErrTrustDomain},
		{"aws empty trust domain", func() (string, error) { return subject.AWSRoleID("", account, "/", "r") }, subject.ErrTrustDomain},
		{"aws empty account", func() (string, error) { return subject.AWSRoleID(td, "", "/", "r") }, subject.ErrSegment},
		{"aws empty name", func() (string, error) { return subject.AWSRoleID(td, account, "/a/", "") }, subject.ErrSegment},
		{"aws dot-dot name", func() (string, error) { return subject.AWSRoleID(td, account, "/", "..") }, subject.ErrSegment},
		{"aws dot-dot in the path", func() (string, error) { return subject.AWSRoleID(td, account, "/a/../", "r") }, subject.ErrSegment},
		{"aws empty part in the path", func() (string, error) { return subject.AWSRoleID(td, account, "/a//b/", "r") }, subject.ErrSegment},
		{"aws two slashes as the path", func() (string, error) { return subject.AWSRoleID(td, account, "//", "r") }, subject.ErrSegment},
		{"aws IAM character outside the SPIFFE set", func() (string, error) { return subject.AWSRoleID(td, account, "/", "a+b") }, subject.ErrSegment},
		{"aws over the limit", func() (string, error) { return subject.AWSRoleID(td, account, "/", long) }, subject.ErrLength},
		{"azure bad trust domain", func() (string, error) { return subject.AzureManagedIdentityID("a b", tenant, princ) }, subject.ErrTrustDomain},
		{"azure empty tenant", func() (string, error) { return subject.AzureManagedIdentityID(td, "", princ) }, subject.ErrSegment},
		{"azure empty principal", func() (string, error) { return subject.AzureManagedIdentityID(td, tenant, "") }, subject.ErrSegment},
		{"azure slash in the tenant", func() (string, error) { return subject.AzureManagedIdentityID(td, "a/b", princ) }, subject.ErrSegment},
		{"azure dot-dot", func() (string, error) { return subject.AzureManagedIdentityID(td, tenant, "..") }, subject.ErrSegment},
		// U+212A KELVIN SIGN lower-cases to an ASCII k in Unicode; an ID must not be made of it.
		{"azure Kelvin sign", func() (string, error) { return subject.AzureManagedIdentityID(td, "\u212a", princ) }, subject.ErrSegment},
		{"azure over the limit", func() (string, error) { return subject.AzureManagedIdentityID(td, tenant, long) }, subject.ErrLength},
	} {
		t.Run(c.name, func(t *testing.T) {
			id, err := c.build()
			if !errors.Is(err, c.want) || id != "" {
				t.Errorf("%q, %v; want no ID and %v", id, err, c.want)
			}
		})
	}
}

// What the parser reads and a builder makes agree on the limit: a part that makes an ID of 2048 bytes is read, and
// one byte more is refused by both.
//
// verifies: REQ-WORKLOAD-008
func TestAWSRoleAtTheLimit(t *testing.T) {
	rest := 2048 - len("spiffe://"+td+"/aws/"+account+"/role/")
	id, err := subject.AWSRoleID(td, account, "/", strings.Repeat("r", rest))
	if err != nil || len(id) != 2048 {
		t.Fatalf("%d bytes, %v", len(id), err)
	}
	w, err := subject.ParseWorkloadID(id)
	if err != nil || w.Kind != subject.WorkloadAWS || len(w.RoleName) != rest {
		t.Errorf("%+v, %v", w, err)
	}
}

// The existing builders are as they were: the unchanged ID forms and the unchanged reasons.
func TestExistingBuildersKeepTheirForm(t *testing.T) {
	if id, err := subject.CIJobID(td, "o/r"); err != nil || id != "spiffe://prod.example.com/ci/github/o/r" {
		t.Errorf("CIJobID: %q, %v", id, err)
	}
	if _, err := subject.CIJobID(td, "o"); !errors.Is(err, subject.ErrSegment) {
		t.Errorf("CIJobID without a slash: %v", err)
	}
	if id, err := subject.ServiceAccountID(td, "c", "n", "s"); err != nil || id != "spiffe://prod.example.com/k8s/c/ns/n/sa/s" {
		t.Errorf("ServiceAccountID: %q, %v", id, err)
	}
}
