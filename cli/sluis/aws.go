package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/opwerm/sluis/v2/kits/go/cli"
)

const (
	// stsVersion is the version of the STS query API.
	stsVersion = "2011-06-15"
	// maxSTSBody bounds the answer of STS; a real one is a few kilobytes.
	maxSTSBody = 64 << 10
	// The bounds of DurationSeconds of AssumeRoleWithWebIdentity; the role's own maximum may be lower.
	minSTSDuration = 15 * time.Minute
	maxSTSDuration = 12 * time.Hour
)

var (
	roleARNPattern = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,576}$`)
	// The region is part of the host name of the default endpoint, so it is held to the shape of a region.
	regionPattern = regexp.MustCompile(`^[a-z0-9]{2,8}(-[a-z0-9]{1,16}){1,3}$`)
)

type awsFlags struct {
	audienceFlags
	roleARN, region, endpoint string
	duration                  time.Duration
}

func (a *app) awsCommand() command {
	var f awsFlags
	return command{
		name: "aws",
		flags: func(fs *flag.FlagSet) {
			f.add(fs)
			fs.StringVar(&f.roleARN, "role-arn", "", "the ARN of the IAM role to assume (required)")
			fs.StringVar(&f.region, "region", "", "the AWS region whose STS endpoint is called (required)")
			fs.DurationVar(&f.duration, "duration", 0, "how long the credentials last, 15m to 12h; STS decides when not set")
			fs.StringVar(&f.endpoint, "sts-endpoint", "", "the STS endpoint, for another AWS partition; https://sts.REGION.amazonaws.com when not set")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if err := f.check("aws", positional); err != nil {
				return err
			}
			return a.aws(ctx, f, res)
		},
	}
}

// awsCredential is the output of a credential_process program of the AWS SDKs and tools. Its member names are theirs.
type awsCredential struct {
	Version         int    `json:"Version"`
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
	Expiration      string `json:"Expiration"`
}

// aws exchanges the sign-in for the audience and trades that token at STS for the credentials of the role
// (AssumeRoleWithWebIdentity). The call carries the token and nothing else that authenticates, so it is not signed.
// The credentials go to standard output and are kept nowhere.
func (a *app) aws(ctx context.Context, f awsFlags, res *result) error {
	endpoint, err := f.stsURL()
	if err != nil {
		return err
	}
	e, set, err := a.accessToken(ctx, f.issuer, f.audience, "")
	if err != nil {
		return err
	}
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {stsVersion},
		"RoleArn":          {f.roleARN},
		"RoleSessionName":  {roleSessionName(set.Subject)},
		"WebIdentityToken": {e.AccessToken},
	}
	if f.duration != 0 {
		form.Set("DurationSeconds", strconv.FormatInt(int64(f.duration/time.Second), 10))
	}
	c, err := a.assumeRole(ctx, endpoint, form)
	if err != nil {
		return err
	}
	b, err := json.Marshal(c) //nolint:gosec // G117: printing the credentials is what the command is for
	if err != nil {
		return err
	}
	res.AWS, res.Text = c, string(b)
	return nil
}

// stsURL checks the flags of the STS call, before any token is asked for, and returns where it goes.
func (f *awsFlags) stsURL() (string, error) {
	if !roleARNPattern.MatchString(f.roleARN) {
		return "", cli.Usage(errors.New("--role-arn is required: the ARN of an IAM role"))
	}
	if !regionPattern.MatchString(f.region) {
		return "", cli.Usage(errors.New("--region is required: an AWS region"))
	}
	if f.duration != 0 && (f.duration < minSTSDuration || f.duration > maxSTSDuration || f.duration%time.Second != 0) {
		return "", cli.Usage(errors.New("--duration must be whole seconds from 15m to 12h"))
	}
	if f.endpoint == "" {
		return "https://sts." + f.region + ".amazonaws.com/", nil
	}
	u, err := checkEndpoint(f.endpoint)
	if err != nil {
		return "", cli.Usage(fmt.Errorf("--sts-endpoint: %w", err))
	}
	if u.RawQuery != "" {
		return "", cli.Usage(errors.New("--sts-endpoint: the URL has a query"))
	}
	return u.String(), nil
}

// roleSessionName names the session by a hash of the subject: the same person gets the same name, the name says nothing
// about them, and it uses only the characters AWS allows (2 to 64 of them).
func roleSessionName(subject string) string {
	sum := sha256.Sum256([]byte(subject))
	return "sluis-" + hex.EncodeToString(sum[:16])
}

// assumeRole posts the request to STS. No error carries anything of the request or of the answer: the reasons are a
// closed list.
func (a *app) assumeRole(ctx context.Context, endpoint string, form url.Values) (*awsCredential, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("sts: cannot make the request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// A redirect would carry the token to another address, so none is followed, whatever the client does elsewhere.
	hc := *a.hc
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sts: %w", urlErrorWithoutURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSTSBody+1))
	if err != nil {
		return nil, errors.New("sts: the answer could not be read")
	}
	if len(body) > maxSTSBody {
		return nil, errors.New("sts: the answer is too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, stsFailure(resp.StatusCode, body)
	}
	var out struct {
		XMLName         xml.Name `xml:"AssumeRoleWithWebIdentityResponse"`
		AccessKeyID     string   `xml:"AssumeRoleWithWebIdentityResult>Credentials>AccessKeyId"`
		SecretAccessKey string   `xml:"AssumeRoleWithWebIdentityResult>Credentials>SecretAccessKey"`
		SessionToken    string   `xml:"AssumeRoleWithWebIdentityResult>Credentials>SessionToken"`
		Expiration      string   `xml:"AssumeRoleWithWebIdentityResult>Credentials>Expiration"`
	}
	if xml.Unmarshal(body, &out) != nil || out.AccessKeyID == "" || out.SecretAccessKey == "" || out.SessionToken == "" {
		return nil, errors.New("sts: the answer holds no credentials")
	}
	until, err := time.Parse(time.RFC3339, out.Expiration)
	if err != nil || !until.After(a.now()) {
		return nil, errors.New("sts: the credentials have no expiry in the future")
	}
	return &awsCredential{
		Version: 1, AccessKeyID: out.AccessKeyID, SecretAccessKey: out.SecretAccessKey, SessionToken: out.SessionToken,
		Expiration: until.UTC().Format(time.RFC3339),
	}, nil
}

// stsRefusals are the error codes of STS that say the request is refused, and the reason each is given here.
var stsRefusals = map[string]string{ //nolint:gosec // G101: the names of STS error codes, not credentials
	"AccessDenied":              "aws.access_denied",
	"ExpiredTokenException":     "aws.token_expired",
	"IDPRejectedClaim":          "aws.claim_rejected",
	"InvalidIdentityToken":      "aws.invalid_identity_token",
	"MalformedPolicyDocument":   "aws.request_invalid",
	"PackedPolicyTooLarge":      "aws.request_invalid",
	"ValidationError":           "aws.request_invalid",
	"RegionDisabledException":   "aws.region_disabled",
	"InvalidClientTokenId":      "aws.refused",
	"MissingAuthenticationCode": "aws.refused",
}

// stsFailure maps an error answer of STS to a refusal (exit 3) or a failure (exit 1). The message of the answer is
// written freely by the other side and is dropped, and so is a code that is not on the list.
func stsFailure(status int, body []byte) error {
	var e struct {
		XMLName xml.Name `xml:"ErrorResponse"`
		Code    string   `xml:"Error>Code"`
	}
	_ = xml.Unmarshal(body, &e)
	switch {
	case e.Code == "IDPCommunicationError":
		return errors.New("sts: AWS could not read the issuer's metadata or key set; try again, and check that AWS can reach the issuer")
	case e.Code == "Throttling" || e.Code == "ThrottlingException":
		return errors.New("sts: too many requests; try again later")
	case status >= 400 && status < 500:
		if reason, ok := stsRefusals[e.Code]; ok {
			return refused(reason)
		}
		return refused("aws.refused")
	default:
		return fmt.Errorf("sts: the endpoint answered %d", status)
	}
}
