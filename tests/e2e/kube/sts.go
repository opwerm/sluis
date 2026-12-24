package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// The role and the region of the run: the example account of docs/contributing/public-content.md.
const (
	roleARN = "arn:aws:iam::123456789012:role/deployer"
	region  = "eu-example-1"
)

type stsCredentials struct {
	AccessKeyID     string `xml:"AccessKeyId" json:"AccessKeyId"`
	SecretAccessKey string `xml:"SecretAccessKey" json:"SecretAccessKey"`
	SessionToken    string `xml:"SessionToken" json:"SessionToken"`
	Expiration      string `xml:"Expiration" json:"Expiration"`
}

// fakeSTS answers AssumeRoleWithWebIdentity as STS does, after the checks STS and a role's trust policy make: the
// signature against the issuer's key set, the issuer, the audience and the expiry of the token, the role, and the name
// of the session.
type fakeSTS struct {
	jwks    jose.JSONWebKeySet
	subject string
	issued  stsCredentials

	mu       sync.Mutex
	accepted int
	refusal  error
}

func (f *fakeSTS) check(req *http.Request) error {
	if req.Method != http.MethodPost || req.Header.Get("Authorization") != "" {
		return errors.New("want an unsigned POST")
	}
	if err := req.ParseForm(); err != nil {
		return err
	}
	p := req.PostForm
	if p.Get("Action") != "AssumeRoleWithWebIdentity" || p.Get("Version") != "2011-06-15" {
		return fmt.Errorf("action %q version %q", p.Get("Action"), p.Get("Version"))
	}
	if p.Get("RoleArn") != roleARN {
		return fmt.Errorf("role %q, want %q", p.Get("RoleArn"), roleARN)
	}
	// The name is a hash of the subject: nothing of the person's name or mail.
	sum := sha256.Sum256([]byte(f.subject))
	name := p.Get("RoleSessionName")
	if name != "sluis-"+hex.EncodeToString(sum[:16]) || strings.Contains(name, "alice") || strings.Contains(name, f.subject) {
		return fmt.Errorf("session name %q is not the hash of the subject", name)
	}
	tok, err := jwt.ParseSigned(p.Get("WebIdentityToken"), []jose.SignatureAlgorithm{jose.ES384})
	if err != nil {
		return errors.New("the token is not an ES384 JWS")
	}
	var c jwt.Claims
	if err := tok.Claims(f.jwks, &c); err != nil {
		return errors.New("the signature does not verify against /jwks")
	}
	if err := c.Validate(jwt.Expected{Issuer: issuer, Subject: f.subject, Time: time.Now()}); err != nil {
		return fmt.Errorf("the token's claims: %w", err)
	}
	if c.Expiry == nil || !slices.Equal(c.Audience, jwt.Audience{awsAudience}) {
		return fmt.Errorf("the token's aud is %v, want %s alone, with an expiry", c.Audience, awsAudience)
	}
	return nil
}

func (f *fakeSTS) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	req.Body = http.MaxBytesReader(w, req.Body, 1<<16)
	err := f.check(req)
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "text/xml")
	if err != nil {
		f.refusal = err
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "<ErrorResponse><Error><Code>InvalidIdentityToken</Code></Error></ErrorResponse>")
		return
	}
	f.accepted++
	_ = xml.NewEncoder(w).Encode(struct {
		XMLName     xml.Name       `xml:"AssumeRoleWithWebIdentityResponse"`
		Credentials stsCredentials `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
	}{Credentials: f.issued})
}

func random() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// aws runs `sluis aws` with `--sts-endpoint` at the fake STS and checks the credential_process object it prints.
func (r *run) aws(ctx context.Context) error {
	f := &fakeSTS{subject: r.subject}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/jwks", http.NoBody)
	if err != nil {
		return err
	}
	res, err := r.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&f.jwks) != nil {
		return fmt.Errorf("GET /jwks: status %d", res.StatusCode)
	}
	for _, v := range []*string{&f.issued.AccessKeyID, &f.issued.SecretAccessKey, &f.issued.SessionToken} {
		if *v, err = random(); err != nil {
			return err
		}
	}
	f.issued.Expiration = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	server := httptest.NewServer(f)
	defer server.Close()

	out, err := r.sluis(ctx, "aws", "--audience", awsAudience, "--role-arn", roleARN, "--region", region, "--sts-endpoint", server.URL)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refusal != nil {
		return fmt.Errorf("the fake STS refused the request: %w", f.refusal)
	}
	if err != nil {
		return err
	}
	var got struct {
		Version int `json:"Version"`
		stsCredentials
	}
	var members map[string]any
	if json.Unmarshal([]byte(out), &got) != nil || json.Unmarshal([]byte(out), &members) != nil {
		return errors.New("standard output is not one JSON object")
	}
	if f.accepted != 1 || len(members) != 5 || got.Version != 1 || got.stsCredentials != f.issued {
		return fmt.Errorf("the credential_process object (Version %d, %d members, %d calls of STS) is not the answer of STS", got.Version, len(members), f.accepted)
	}
	fmt.Println("STS verified the token against /jwks: aud " + awsAudience + ", the role, a hashed session name")
	fmt.Println("credential_process JSON: Version 1 and the four members of STS's answer")
	return nil
}
