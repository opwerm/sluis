package main

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"connectrpc.com/connect"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/handoff"
)

// requestOut is one request of the `requests` member of the JSON object of `sluis key request`.
type requestOut struct {
	Stem  string    `json:"stem"`
	Kind  string    `json:"kind"`
	Files []fileOut `json:"files"`
}

// fileOut is a file the command wrote.
type fileOut struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// keyOut is one entry of the `keys` member of `key request` and `key status` (cli.md, "JSON output"). `key status` fills
// all of it; the members after Fingerprint are the ones a request has no value for.
type keyOut struct {
	Purpose     string `json:"purpose"`
	Boundary    string `json:"boundary"`
	Store       string `json:"store"`
	Slot        string `json:"slot,omitempty"`
	Fingerprint string `json:"fingerprint"`
	// NotAfter is the earliest end of validity in the installed chain, RFC 3339 in UTC; absent when no certificate is
	// installed. DaysLeft is the whole days until then, negative once it has ended.
	NotAfter string `json:"not_after,omitempty"`
	DaysLeft *int   `json:"days_left,omitempty"`
	Level    string `json:"level,omitempty"`
	// Certificate says whether a chain is installed for the key: "installed" or "none". A script reads this, because a key
	// with no certificate has no expiry and no level, which is not the same as a key with time left.
	Certificate string `json:"certificate,omitempty"`
	// code is the exit code of the level: 0, 10, 11 or 12.
	code int
}

// requestCommand is `sluis key request`: it asks key@ on this node for the key of the boundary's X.509 intermediate,
// has key@ sign a PKCS#10 request for it, and writes the request and the proof of where the key lives, for the person
// who takes them to root custody. It prints the key's fingerprint, which the person compares with the one the certifier
// shows before anything is signed.
func (a *app) requestCommand() command {
	var (
		out, purpose, socket, cn, caBundle string
		replace                            bool
		stem                               string
		zones                              repeated
		leafNeedsIP                        bool
		// The flags that are gone, kept so that a script that gives one is told what to do instead.
		trustDomains, ranges repeated
	)
	return command{
		name: "key request",
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&out, "out", defaultRequestDir, "the directory the request and the proof are written to")
			fs.StringVar(&purpose, "purpose", handoffPurpose, "the key purpose to request; the first working version requests "+handoffPurpose)
			fs.StringVar(&socket, "socket", "", "key@'s admin socket; by default "+keyAdminSocketPrefix+"/<boundary>/admin.sock")
			fs.StringVar(&cn, "common-name", "", "the common name of the intermediate: 1 to 64 printable ASCII characters, no space at either end and no two in a row; by default \"sluis <boundary> intermediate\"")
			fs.StringVar(&caBundle, "ca-bundle", "", "the CA bundle this host holds, when it holds one: a request whose common name or key is that of a root in it is refused, as a certifier refuses it")
			fs.Var(&zones, "dns-zone", "a permitted DNS name of the intermediate: a public host or a zone of the boundary; repeat for each")
			fs.BoolVar(&leafNeedsIP, "leaf-needs-ip", false, "a leaf of this intermediate needs an IP address: the request then says nothing about IP addresses, and the intermediate does not limit them at all; without it every IP address is excluded")
			fs.Var(&trustDomains, "trust-domain", "removed: an intermediate carries no URI limit")
			fs.Var(&ranges, "ip-range", "removed: an intermediate carries no IP range; see --leaf-needs-ip")
			fs.StringVar(&stem, "stem", "", "the name of the two files; by default <boundary>-<host name>-<first 8 digits of the SHA-256 of the request>, so that every request has a name of its own")
			fs.BoolVar(&replace, "replace", false, "replace a request of the same --stem; an answer to the old request is then refused")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 {
				return cli.Usage(errors.New("key request takes no argument"))
			}
			if len(trustDomains) != 0 {
				return cli.Usage(errors.New("--trust-domain was removed: an intermediate carries no URI limit, because common programs refuse a good certificate under one. Leave the flag out and name the DNS names with --dns-zone. Whoever reads a SPIFFE ID checks the trust domain itself"))
			}
			if len(ranges) != 0 {
				return cli.Usage(errors.New("--ip-range was removed: an intermediate carries no IP range, because common programs refuse a good certificate under one. Leave the flag out to exclude every IP address, or give --leaf-needs-ip for no IP limit"))
			}
			if a.boundary == "" || !validBoundary(a.boundary) {
				return cli.Usage(errors.New("name the boundary with --boundary"))
			}
			if purpose != handoffPurpose {
				return cli.Usage(fmt.Errorf("--purpose: the first working version requests %s only", handoffPurpose))
			}
			// Without a name every request has files of its own, so there is nothing that --replace could mean.
			if replace && stem == "" {
				return cli.Usage(errors.New("--replace needs --stem: without it every request has a name of its own and replaces none"))
			}
			name, err := a.requestName(stem)
			if err != nil {
				return cli.Usage(err)
			}
			if cn == "" {
				cn = "sluis " + a.boundary + " intermediate"
			}
			if err := handoff.ValidCommonName(cn); err != nil {
				return cli.Usage(fmt.Errorf("--common-name: %w", err))
			}
			var roots []*x509.Certificate
			if caBundle != "" {
				b, err := readSmall(caBundle)
				if err != nil {
					return fmt.Errorf("key request: the CA bundle cannot be read: %w", err)
				}
				if roots, _, err = handoff.ParseBundle(b); err != nil {
					return refused(reasonOf(err), "ca-bundle")
				}
			}
			cons := handoff.Constraints{DNS: zones, LeafNeedsIP: leafNeedsIP}
			if err := cons.Validate(); err != nil {
				return cli.Usage(fmt.Errorf("name the boundary's DNS names with --dns-zone: %w", err))
			}
			return a.makeRequest(ctx, name, socket, out, replace, handoff.RequestSpec{Subject: pkix.Name{CommonName: cn}, Constraints: cons, Roots: roots}, res)
		},
	}
}

// stemDigits is how much of the SHA-256 of the request a default stem ends with.
const stemDigits = 8

// requestName returns how to name the files of a request once it is signed: the stem given with --stem, or
// <boundary>-<node>-<digits of the request's SHA-256>. A certifier takes a request only under a name it has not seen, and a
// renewal or a second node of the boundary is a new request: the digest tells them apart without a clock. The node is the
// host name, because no call says the node's name here. What can be checked of the name is checked before key@ signs.
func (a *app) requestName(given string) (func(der []byte) string, error) {
	if given != "" {
		if !handoff.ValidStem(given) {
			return nil, errors.New("--stem: 1 to 63 lower-case letters, digits and hyphens, beginning with a letter or a digit")
		}
		return func([]byte) string { return given }, nil
	}
	hostname := a.hostname
	if hostname == nil {
		hostname = os.Hostname
	}
	node, err := hostname()
	if err != nil || node == "" {
		return nil, errors.New("the host name cannot be read, so the request has no default name: give one with --stem")
	}
	node = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(node))
	prefix := a.boundary + "-" + node + "-"
	if !handoff.ValidStem(prefix + strings.Repeat("0", stemDigits)) {
		return nil, errors.New("the boundary and the host name make no stem of the hand-off contract (at most 63 characters): give one with --stem")
	}
	return func(der []byte) string { return prefix + handoff.RequestDigest(der)[:stemDigits] }, nil
}

func (a *app) makeRequest(ctx context.Context, name func([]byte) string, socket, outDir string, replace bool, spec handoff.RequestSpec, res *result) error {
	c := a.handoffClient(socket)
	prep, err := c.Prepare(ctx, connect.NewRequest(&keyv2alpha1.PrepareRequest{Purpose: handoffPurpose}))
	if err != nil {
		return keyCallError("key request", err)
	}
	spki := prep.Msg.GetSpkiDer()
	info, err := handoff.CertificationRequestInfo(spki, spec)
	if err != nil {
		return cli.Usage(err)
	}
	signed, err := c.SignRequest(ctx, connect.NewRequest(&keyv2alpha1.SignRequestRequest{Purpose: handoffPurpose, Info: info}))
	if err != nil {
		return keyCallError("key request", err)
	}
	der, err := handoff.AssembleCSR(info, signed.Msg.GetSignatureDer())
	if err != nil {
		return fmt.Errorf("key request: %w", err)
	}
	csrPEM := handoff.CSRPEM(der)
	proof := &handoff.Proof{RequestSHA256: handoff.RequestDigest(der), Store: prep.Msg.GetStore(), Attestation: prep.Msg.GetAttestation()}
	if proof.Store == handoff.StorePIV {
		if err := proof.CheckAttestationShape(); err != nil {
			return refused("malformed", "attestation")
		}
	}
	proofJSON, err := proof.Marshal()
	if err != nil {
		return fmt.Errorf("key request: %w", err)
	}
	// Never write a request that the certifier would refuse as unreadable: the files are read back by its checks 1 to 5.
	csr, _, err := handoff.CheckRequest(csrPEM, proofJSON)
	if err != nil {
		return fmt.Errorf("key request: key@ made a request that fails the contract's checks: %w", err)
	}
	if fingerprint(csr.RawSubjectPublicKeyInfo) != fingerprint(spki) {
		return errors.New("key request: the request holds another key than key@ named")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil { //nolint:gosec // public material, read by the person at the ceremony
		return fmt.Errorf("key request: %w", err)
	}
	stem := name(der)
	csrPath := filepath.Join(outDir, stem+".csr.pem")
	proofPath := filepath.Join(outDir, stem+".proof.json")
	if err := writeNew(csrPath, csrPEM, replace); err != nil {
		return fmt.Errorf("key request: %w", err)
	}
	if err := writeNew(proofPath, proofJSON, replace); err != nil {
		_ = os.Remove(csrPath)
		return fmt.Errorf("key request: %w", err)
	}
	fp := fingerprint(spki)
	res.Keys = append(res.Keys, keyOut{Purpose: handoffPurpose, Boundary: a.boundary, Store: proof.Store, Fingerprint: fp})
	res.Requests = append(res.Requests, requestOut{Stem: stem, Kind: handoff.TypeX509, Files: []fileOut{
		{Path: csrPath, SHA256: fileDigest(csrPEM)}, {Path: proofPath, SHA256: fileDigest(proofJSON)},
	}})
	var b strings.Builder
	fmt.Fprintf(&b, "%s: store %s, key fingerprint %s\n", stem, proof.Store, fp)
	fmt.Fprintf(&b, "  %s\n  %s\n", csrPath, proofPath)
	b.WriteString("Take both files to the ceremony and compare the fingerprint with the one the certifier shows.")
	res.Text = b.String()
	return nil
}
