package main

// `sluis kv` (docs/reference/cli.md): the person's side of KvService. It calls `entry` at the issuer with the person's
// access token for the audience `kv`, in the Connect protocol's JSON form. A value comes from standard input or a file
// and never from an argument, and no error message holds a value, a token or anything the other side wrote.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	kvv2alpha1 "sluis.id/v2/gen/go/sluis/kv/v2alpha1"
	"sluis.id/v2/gen/go/sluis/kv/v2alpha1/kvv2alpha1connect"
	"sluis.id/v2/kits/go/cli"
)

const (
	// kvAudience is the client id of the KV service, a resource client (ADR 0051).
	kvAudience = "kv"
	// kvValueMax is the largest value kv takes (ADR 0047). It is checked here so that a value is not sent to be refused.
	kvValueMax = 256 << 10
	// kvAnswerMax bounds an answer; the largest is a value in base64 with its custom metadata.
	kvAnswerMax = 1 << 20
	// kvPagesMax bounds the pages of one listing: past the 10,000 secrets a store may hold, at 500 names a page.
	kvPagesMax = 100
	kvPageSize = 500
)

// kvPauses are the waits before a write is sent again; there is one attempt more than there are waits.
var kvPauses = []time.Duration{200 * time.Millisecond, time.Second, 3 * time.Second}

// kvOut is the `kv` member of the JSON output (cli.md, "JSON output").
type kvOut struct {
	Store          string            `json:"store"`
	Path           string            `json:"path,omitempty"`
	Folder         *string           `json:"folder,omitempty"`
	Version        uint64            `json:"version,omitempty"`
	CreatedAt      string            `json:"created_at,omitempty"`
	Data           json.RawMessage   `json:"data,omitempty"`
	CustomMetadata map[string]string `json:"custom_metadata,omitempty"`
	Names          []string          `json:"names,omitempty"`
	Metadata       json.RawMessage   `json:"metadata,omitempty"`
	// Versions are the versions that delete, undelete or destroy named, as they are now.
	Versions []kvVersionOut `json:"versions,omitempty"`
	// SecretDestroyed is set when destroy --secret took the whole secret.
	SecretDestroyed bool         `json:"secret_destroyed,omitempty"`
	Rewrap          *kvRewrapOut `json:"rewrap,omitempty"`
}

// kvWords are the words of a command for the outcomes that only the command can explain.
type kvWords struct {
	// open is said when every attempt left open whether the call was done. A command without it is sent once: a read, which
	// a person runs again.
	open string
	// precondition explains `failed_precondition`.
	precondition string
}

var kvWrite = kvWords{
	open:         "the write is not confirmed, and an attempt may have stored it: check with sluis kv metadata before writing again",
	precondition: "the secret is not as the write expects: --cas is not the current version, or the store or the secret requires --cas",
}

func (a *app) kvGetCommand() command {
	var issuer, version string
	return command{
		name: "kv get",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			fs.StringVar(&version, "version", "", "the version to read; the current one when not set")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 2 {
				return cli.Usage(errors.New("kv get takes a store and a path"))
			}
			var n uint64
			if version != "" {
				var err error
				if n, err = strconv.ParseUint(version, 10, 64); err != nil || n == 0 {
					return cli.Usage(errors.New("--version must be a whole number from 1"))
				}
			}
			return a.kvGet(ctx, issuer, positional[0], positional[1], n, res)
		},
	}
}

func (a *app) kvPutCommand() command {
	var issuer, file string
	var check *uint64
	return command{
		name: "kv put",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			fs.StringVar(&file, "file", "-", "the file that holds the value, one JSON object; - is standard input")
			// An empty value is refused too: an unset variable of a script must not turn the check off.
			fs.Func("cas", "write only when the current version is this `version`; 0 only when there is no secret", func(s string) error {
				n, err := strconv.ParseUint(s, 10, 64)
				if err != nil {
					return errors.New("it is a whole number from 0")
				}
				check = &n
				return nil
			})
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 2 {
				// The arguments are not named: one of them may be the value.
				return cli.Usage(errors.New("kv put takes a store and a path, and no value: the value is read from standard input or --file"))
			}
			return a.kvPut(ctx, issuer, positional[0], positional[1], file, check, res)
		},
	}
}

func (a *app) kvListCommand() command {
	var issuer string
	return command{
		name:  "kv list",
		flags: func(fs *flag.FlagSet) { kvIssuerFlag(fs, &issuer) },
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) < 1 || len(positional) > 2 {
				return cli.Usage(errors.New("kv list takes a store and, optionally, a folder"))
			}
			folder := ""
			if len(positional) == 2 {
				folder = strings.TrimSuffix(positional[1], "/")
			}
			return a.kvList(ctx, issuer, positional[0], folder, res)
		},
	}
}

func (a *app) kvMetadataCommand() command {
	var issuer string
	var settings kvv2alpha1.PutMetadataRequest
	var noCustom bool
	return command{
		name: "kv metadata",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			kvSettingsFlags(fs, &settings)
			fs.BoolVar(&noCustom, "no-custom", false, "remove all custom metadata")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 2 {
				return cli.Usage(errors.New("kv metadata takes a store and a path"))
			}
			if noCustom {
				if settings.GetCustomMetadata() != nil {
					return cli.Usage(errors.New("give --custom or --no-custom, and not both"))
				}
				// A message with no pair removes them all (kv.proto).
				settings.CustomMetadata = &kvv2alpha1.CustomMetadata{}
			}
			change := kvSettingsGiven(&settings)
			switch {
			case !change && settings.GetIfMatch() == "":
				return a.kvMetadata(ctx, issuer, positional[0], positional[1], res)
			case !change:
				return cli.Usage(errors.New("--if-match goes with a setting to change"))
			case settings.GetIfMatch() == "":
				return cli.Usage(errors.New("a change of settings needs --if-match with the etag that sluis kv metadata prints"))
			}
			settings.Store, settings.Path = positional[0], positional[1]
			return a.kvPutMetadata(ctx, issuer, &settings, res)
		},
	}
}

func kvIssuerFlag(fs *flag.FlagSet, issuer *string) {
	fs.StringVar(issuer, "issuer", "", "the issuer URL; from the cache when only one is signed in")
}

func (a *app) kvGet(ctx context.Context, issuer, store, path string, version uint64, res *result) error {
	var reply kvv2alpha1.GetResponse
	req := &kvv2alpha1.GetRequest{Store: store, Path: path, Version: version}
	if err := a.kvCall(ctx, issuer, kvv2alpha1connect.KvServiceGetProcedure, req, &reply, kvWords{}); err != nil {
		return err
	}
	data := reply.GetData()
	if !json.Valid(data) {
		return errors.New("kv: the answer holds no JSON value")
	}
	res.KV = &kvOut{
		Store: store, Path: path, Version: reply.GetInfo().GetVersion(), CreatedAt: kvTime(reply.GetInfo().GetCreatedAt()),
		Data: data, CustomMetadata: reply.GetCustomMetadata(),
	}
	res.Text = string(data)
	return nil
}

func (a *app) kvPut(ctx context.Context, issuer, store, path, file string, cas *uint64, res *result) error {
	data, err := a.kvValue(file)
	if err != nil {
		return err
	}
	// Made once: every attempt carries the same id, so kv writes one version however often it is asked (ADR 0085).
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return errors.New("kv: no random request id")
	}
	req := &kvv2alpha1.PutRequest{Store: store, Path: path, Data: data, Cas: cas, RequestId: hex.EncodeToString(id)}
	var reply kvv2alpha1.PutResponse
	if err := a.kvCall(ctx, issuer, kvv2alpha1connect.KvServicePutProcedure, req, &reply, kvWrite); err != nil {
		return err
	}
	v := reply.GetInfo().GetVersion()
	if v == 0 {
		return errors.New("kv: the answer names no version")
	}
	res.KV = &kvOut{Store: store, Path: path, Version: v, CreatedAt: kvTime(reply.GetInfo().GetCreatedAt())}
	res.Text = "version " + strconv.FormatUint(v, 10)
	return nil
}

// kvValue reads the value from the file, or from standard input for "-", byte for byte.
func (a *app) kvValue(file string) ([]byte, error) {
	in := a.stdin
	if file != "-" {
		f, err := os.Open(file) //nolint:gosec // the person names the file
		if err != nil {
			// The name is not repeated: what was given as a file name may be the value.
			return nil, fmt.Errorf("--file: cannot open it: %w", errors.Unwrap(err))
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	if in == nil {
		return nil, cli.Usage(errors.New("there is no standard input to read the value from"))
	}
	data, err := io.ReadAll(io.LimitReader(in, kvValueMax+1))
	if err != nil {
		return nil, errors.New("the value could not be read")
	}
	switch {
	case len(data) == 0:
		return nil, cli.Usage(errors.New("the value is empty: give one JSON object on standard input or with --file"))
	case len(data) > kvValueMax:
		return nil, kvRefused("kv.too_large", "the value is larger than 256 KiB")
	case !bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("{")) || !json.Valid(data):
		return nil, kvRefused("kv.not_an_object", "the value is not one JSON object")
	}
	return data, nil
}

func (a *app) kvList(ctx context.Context, issuer, store, folder string, res *result) error {
	var names []string
	var token []byte
	for range kvPagesMax {
		var reply kvv2alpha1.ListResponse
		req := &kvv2alpha1.ListRequest{Store: store, Folder: folder, PageSize: kvPageSize, PageToken: token}
		if err := a.kvCall(ctx, issuer, kvv2alpha1connect.KvServiceListProcedure, req, &reply, kvWords{}); err != nil {
			return err
		}
		names = append(names, reply.GetNames()...)
		if token = reply.GetNextPageToken(); len(token) == 0 {
			res.KV = &kvOut{Store: store, Folder: &folder, Names: names}
			res.Text = strings.Join(names, "\n")
			return nil
		}
	}
	return errors.New("kv: the listing does not end")
}

func (a *app) kvMetadata(ctx context.Context, issuer, store, path string, res *result) error {
	var reply kvv2alpha1.GetMetadataResponse
	req := &kvv2alpha1.GetMetadataRequest{Store: store, Path: path}
	if err := a.kvCall(ctx, issuer, kvv2alpha1connect.KvServiceGetMetadataProcedure, req, &reply, kvWords{}); err != nil {
		return err
	}
	return kvMetadataResult(store, path, reply.GetMetadata(), res)
}

func kvMetadataResult(store, path string, m *kvv2alpha1.Metadata, res *result) error {
	if m == nil {
		return errors.New("kv: the answer holds no metadata")
	}
	b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
	if err != nil {
		return errors.New("kv: the metadata cannot be written")
	}
	res.KV = &kvOut{Store: store, Path: path, Metadata: b}
	res.Text = kvMetadataText(m)
	return nil
}

// kvMetadataText is what a person reads. Custom metadata is written quoted: others wrote it, and it must not steer the
// terminal.
func kvMetadataText(m *kvv2alpha1.Metadata) string {
	var b strings.Builder
	line := func(name, value string) { fmt.Fprintf(&b, "%s: %s\n", name, value) }
	line("current_version", strconv.FormatUint(m.GetCurrentVersion(), 10))
	line("oldest_version", strconv.FormatUint(m.GetOldestVersion(), 10))
	line("created_at", kvTime(m.GetCreatedAt()))
	line("updated_at", kvTime(m.GetUpdatedAt()))
	line("max_versions", strconv.FormatUint(uint64(m.GetMaxVersions()), 10))
	line("cas_required", strconv.FormatBool(m.GetCasRequired()))
	if d := m.GetDeleteVersionAfter(); d != nil {
		line("delete_version_after", d.AsDuration().String())
	}
	line("etag", strconv.Quote(m.GetEtag()))
	for _, k := range slices.Sorted(maps.Keys(m.GetCustomMetadata())) {
		line("custom_metadata", strconv.Quote(k)+"="+strconv.Quote(m.GetCustomMetadata()[k]))
	}
	b.WriteString("versions:")
	for _, v := range m.GetVersions() {
		b.WriteString("\n  " + kvVersionText(v))
	}
	return b.String()
}

// kvVersionText is a row of the version table.
func kvVersionText(v *kvv2alpha1.VersionInfo) string {
	row := fmt.Sprintf("%d %s %s", v.GetVersion(), kvState(v), kvTime(v.GetCreatedAt()))
	if v.GetDeletedAt() != nil {
		row += " deleted_at " + kvTime(v.GetDeletedAt())
	}
	return row
}

func kvState(v *kvv2alpha1.VersionInfo) string {
	return strings.ToLower(strings.TrimPrefix(v.GetState().String(), "VERSION_STATE_"))
}

func kvTime(t *timestamppb.Timestamp) string {
	if t == nil {
		return ""
	}
	return t.AsTime().UTC().Format(time.RFC3339)
}

// kvCall makes one call of KvService. With words for an open outcome the request is safe to send again (kv.proto, "Safe
// repeats"), and it is sent again while the answer leaves open whether it was done: `unavailable`, `aborted`, a passed
// deadline or a cut connection. A Put can be stored and still answer `unavailable`, when its audit record could not be
// written (ADR 0047).
func (a *app) kvCall(ctx context.Context, issuer, procedure string, req, reply proto.Message, words kvWords) error {
	e, set, err := a.accessToken(ctx, issuer, kvAudience, "")
	if err != nil {
		return err
	}
	base, err := checkEndpoint(set.Issuer)
	if err != nil {
		return refused("cache.issuer")
	}
	body, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(req)
	if err != nil {
		// The message of the encoder may quote a field.
		return cli.Usage(errors.New("the store, the path and the values given must be UTF-8"))
	}
	url := strings.TrimSuffix(base.String(), "/") + procedure
	for attempt := 0; ; attempt++ {
		open, err := a.kvSend(ctx, url, e.AccessToken, body, reply, words)
		switch {
		case err == nil:
			return nil
		case words.open == "":
			return err
		case !open && attempt == 0:
			return err
		case !open || attempt == len(kvPauses) || ctx.Err() != nil:
			return fmt.Errorf("%s: %w", words.open, err)
		}
		if err := a.pause(ctx, kvPauses[attempt]); err != nil {
			return fmt.Errorf("%s: %w", words.open, err)
		}
	}
}

// kvSend is one attempt. open is true when the request may have been done although it failed.
func (a *app) kvSend(ctx context.Context, url, token string, body []byte, reply proto.Message, words kvWords) (open bool, err error) {
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("kv: cannot make the request")
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Accept", "application/json")
	hr.Header.Set("Authorization", "Bearer "+token)
	// A redirect would carry the token and the value to another address, so none is followed.
	hc := *a.hc
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(hr)
	if err != nil {
		return true, fmt.Errorf("kv: %w", urlErrorWithoutURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, kvAnswerMax+1))
	switch {
	case err != nil:
		return true, errors.New("kv: the answer was cut off")
	case len(answer) > kvAnswerMax:
		return false, errors.New("kv: the answer is too large")
	case resp.StatusCode != http.StatusOK:
		return kvFailure(resp.StatusCode, answer, words)
	}
	proto.Reset(reply)
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(answer, reply); err != nil {
		return false, errors.New("kv: the answer is not what the service gives")
	}
	return false, nil
}

// kvFailure says in plain words what a refusal of `entry` means. Of the answer only the Connect code is read, and only
// the two codes that share the status 400 are told apart by it.
func kvFailure(status int, answer []byte, words kvWords) (open bool, err error) {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(answer, &p)
	switch status {
	case http.StatusBadRequest:
		if p.Code == "failed_precondition" {
			why := words.precondition
			if why == "" {
				why = "sluis cannot do this as things are now"
			}
			return false, kvRefused("kv.precondition", why)
		}
		return false, kvRefused("kv.invalid", "sluis refused the request: check the store, the path and the values given")
	case http.StatusUnauthorized:
		return false, kvRefused("kv.token", "sluis refused the token: sign in again with sluis login")
	case http.StatusForbidden:
		return false, kvRefused("kv.denied",
			"not allowed: policy does not give you this on the path, or there is nothing there you may see; some paths need a fresh sluis login")
	case http.StatusNotFound:
		return false, errors.New("kv: not found: there is no such secret, version or folder")
	case http.StatusRequestEntityTooLarge:
		return false, kvRefused("kv.too_large", "the request is too large")
	case http.StatusTooManyRequests:
		return false, errors.New("kv: too many requests or too much to read: try again later")
	case http.StatusNotImplemented:
		return false, errors.New("kv: this sluis does not serve the command")
	case http.StatusConflict:
		return true, errors.New("kv: another write got there first")
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true, errors.New("kv: sluis cannot answer now")
	default:
		return false, fmt.Errorf("kv: sluis answered %d", status)
	}
}

// kvRefused is a refusal (exit 3) with words for a person and the reason of the JSON output.
func kvRefused(reason, message string) error {
	return &refusal{error: fmt.Errorf("%s: %w", message, cli.ErrRefused), reasons: []string{reason}}
}
