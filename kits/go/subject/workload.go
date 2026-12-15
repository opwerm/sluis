package subject

import "strings"

// AWSRoleID is the SPIFFE ID of an AWS IAM role, `spiffe://<trust-domain>/aws/<account>/role/<path>/<name>` (ADR 0022,
// "SPIFFE identities"; ADR 0070, point 1). The account is written as the caller gives it: which spelling of the
// account a verifier passes is not decided by ADR 0070.
//
// The path is the IAM path of the role, `/` for a role with none, or `/a/b/` for a role under `a/b`. A leading and a
// trailing `/` are not part of the name, so `""`, `"/"` give `.../role/<name>` and `"/a/b/"`, `"a/b"` give
// `.../role/a/b/<name>`: every part of the path is a segment of its own. An empty part of a path (`"/a//b/"`, `"//"`)
// is refused. The IAM role name and path allow characters (`+=,@`) that a SPIFFE path segment does not, and a role that
// has one has no ID (ErrSegment). Case is kept as AWS writes it.
func AWSRoleID(trustDomain, account, path, name string) (string, error) {
	parts := []string{"aws", account, awsRoleWord}
	if path != "" && path != "/" {
		parts = append(parts, strings.Split(strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/"), "/")...)
	}
	return spiffeID(trustDomain, append(parts, name)...)
}

// AzureManagedIdentityID is the SPIFFE ID of an Entra managed identity,
// `spiffe://<trust-domain>/azure/<tenant-id>/mi/<principal-object-id>` (ADR 0070, point 2). The parts are the `tid` and
// the `oid` of the token, which a rename or a move of the resource does not change; the readable resource path
// (`xms_mirid`) is a fact for audit and never part of the name. Both IDs are written in lower case (ASCII), so one
// identity has one ID however the cloud spells its GUIDs.
func AzureManagedIdentityID(trustDomain, tenantID, principalObjectID string) (string, error) {
	return spiffeID(trustDomain, "azure", asciiLower(tenantID), azureMIWord, asciiLower(principalObjectID))
}

// asciiLower lower-cases A-Z only. strings.ToLower would also map some non-ASCII characters (the Kelvin sign) to ASCII
// letters, and an ID that is not ASCII must stay refused.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// The fixed words of the paths, and the provider the CI form has.
const (
	k8sNamespaceWord = "ns"
	k8sAccountWord   = "sa"
	awsRoleWord      = "role"
	azureMIWord      = "mi"
	ciProvider       = "github"
)

// WorkloadKind is the first segment of the path of a workload's SPIFFE ID: what sort of thing the ID names (ADR 0022,
// "SPIFFE identities"; ADR 0070, point 3).
type WorkloadKind string

const (
	// WorkloadHost is `spiffe://<td>/host/<name>`.
	WorkloadHost WorkloadKind = "host"
	// WorkloadK8s is `spiffe://<td>/k8s/<cluster>/ns/<namespace>/sa/<name>`, made by ServiceAccountID.
	WorkloadK8s WorkloadKind = "k8s"
	// WorkloadSluis is `spiffe://<td>/sluis/<actor>`.
	WorkloadSluis WorkloadKind = "sluis"
	// WorkloadCI is `spiffe://<td>/ci/github/<org>/<repo>`, made by CIJobID.
	WorkloadCI WorkloadKind = "ci"
	// WorkloadAWS is `spiffe://<td>/aws/<account>/role/<path>/<name>`, made by AWSRoleID.
	WorkloadAWS WorkloadKind = "aws"
	// WorkloadAzure is `spiffe://<td>/azure/<tenant-id>/mi/<principal-object-id>`, made by AzureManagedIdentityID.
	WorkloadAzure WorkloadKind = "azure"
)

// Workload is a SPIFFE ID read apart. TrustDomain, Kind and Parts are set for every kind; of the named fields, only
// those of the Kind are set, and the others are empty.
type Workload struct {
	TrustDomain string
	Kind        WorkloadKind
	// Parts is what follows the kind in the path, one entry per segment, the fixed words (`ns`, `sa`, `role`, `mi`,
	// `github`) included: for `spiffe://td/k8s/c1/ns/a/sa/b` it is c1, ns, a, sa, b.
	Parts []string

	Host string // WorkloadHost

	Actor string // WorkloadSluis

	Cluster        string // WorkloadK8s
	Namespace      string // WorkloadK8s
	ServiceAccount string // WorkloadK8s

	Org  string // WorkloadCI
	Repo string // WorkloadCI

	Account  string // WorkloadAWS, as written in the ID
	RolePath string // WorkloadAWS: the IAM path without the leading and trailing `/`, empty for a role with none
	RoleName string // WorkloadAWS

	TenantID    string // WorkloadAzure, lower case
	PrincipalID string // WorkloadAzure, lower case
}

// ParseWorkloadID reads the SPIFFE ID of a workload and returns its trust domain, its kind and its parts. It is the
// inverse of the builders: ParseWorkloadID(CIJobID(...)), of ServiceAccountID, AWSRoleID and AzureManagedIdentityID
// give back the inputs of the builder (RolePath in its normal form).
//
// It checks the form and the limits of the SPIFFE ID specification that the builders check, and nothing about whether a
// workload with that ID exists. It refuses with ErrScheme (not `spiffe://`), ErrLength (over 2048 bytes),
// ErrTrustDomain, ErrSegment (an empty, `.` or `..` segment, or a character outside the set) and ErrForm (a first
// segment that is no known kind, a fixed word missing or misplaced, a wrong number of parts). An Azure ID is read in
// lower case only: a builder never writes any other, so an ID with an upper-case letter in a tenant or principal part
// is ErrForm and not a second spelling of the same identity. The ID of any other kind keeps its case.
func ParseWorkloadID(id string) (Workload, error) {
	td, segs, err := splitSPIFFEID(id)
	if err != nil {
		return Workload{}, err
	}
	w := Workload{TrustDomain: td, Kind: WorkloadKind(segs[0]), Parts: segs[1:]}
	p := w.Parts
	switch w.Kind {
	case WorkloadHost:
		if len(p) != 1 {
			return Workload{}, ErrForm
		}
		w.Host = p[0]
	case WorkloadSluis:
		if len(p) != 1 {
			return Workload{}, ErrForm
		}
		w.Actor = p[0]
	case WorkloadK8s:
		if len(p) != 5 || p[1] != k8sNamespaceWord || p[3] != k8sAccountWord {
			return Workload{}, ErrForm
		}
		w.Cluster, w.Namespace, w.ServiceAccount = p[0], p[2], p[4]
	case WorkloadCI:
		if len(p) != 3 || p[0] != ciProvider {
			return Workload{}, ErrForm
		}
		w.Org, w.Repo = p[1], p[2]
	case WorkloadAWS:
		if len(p) < 3 || p[1] != awsRoleWord {
			return Workload{}, ErrForm
		}
		w.Account, w.RoleName = p[0], p[len(p)-1]
		w.RolePath = strings.Join(p[2:len(p)-1], "/")
	case WorkloadAzure:
		if len(p) != 3 || p[1] != azureMIWord || asciiLower(p[0]) != p[0] || asciiLower(p[2]) != p[2] {
			return Workload{}, ErrForm
		}
		w.TenantID, w.PrincipalID = p[0], p[2]
	default:
		return Workload{}, ErrForm
	}
	return w, nil
}
