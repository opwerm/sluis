// Command s3 is the S3 blob driver of exporter@'s backup job: the blob port over one bucket and prefix, for the archives that must leave
// the node (ADR 0076, ADR 0088). It is chosen instead of the folder driver (drivers/exporter/fs) on the same socket; the folder
// driver is the default.
//
//	s3 serve --socket PATH --bucket NAME --region REGION [--prefix P/] [--endpoint URL] [--socket-gid GID]
//	s3 check --bucket NAME --region REGION [--prefix P/] [--endpoint URL]
//	s3 version
//
// The driver is atoom's (atoom.id/blob/s3, pinned by release: third_party/atoom/README.md). This file is what is sluis's: the socket
// with the peer credentials of its caller, the owner check (only exporter@ may open it), the command line and the AWS client. No pointer
// is declared, so every object is written once: a put is refused, and the port has no delete.
//
// No flag and no file of sluis holds a credential. The AWS SDK finds them by its default chain, which on a node is the file named
// AWS_CONFIG_FILE with a credential_process (IAM Roles Anywhere; docs/runtimes/bare-metal.md, "Backups to a bucket").
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/logging"

	"atoom.id/blob/s3"

	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/registry"
	"sluis.id/kits/go/rpc"
)

// name is the registry name of the driver's user; its owner is exporter.
const name = "driver-exporter-s3"

const (
	// objectMax is the largest object: the largest backup archive (sluis_kit::BACKUP_ARCHIVE_MAX, ADR 0088).
	objectMax = 8 << 20
	// messageMax is the largest request the socket reads (sluis_kit::BACKUP_MESSAGE_MAX), more than the 4 MiB of every other
	// socket, because a create holds a whole archive.
	messageMax = objectMax + 64<<10
	// defaultDeadline is the deadline of a call that carries none, as the folder driver has it.
	defaultDeadline = 30 * time.Second
)

// options are where the objects go. None of it is a secret.
type options struct{ bucket, region, prefix, endpoint string }

// owner returns the actor that owns the driver: exporter. The driver's socket serves nobody else.
func owner() string {
	o, _ := registry.DriverOwner(name)
	return o
}

// problems says what is wrong with the options, by flag and never by value.
func (o options) problems() []string {
	var out []string
	if o.bucket == "" {
		out = append(out, "--bucket is required")
	}
	if o.region == "" {
		out = append(out, "--region is required")
	}
	if o.endpoint != "" && !endpointAllowed(o.endpoint) {
		out = append(out, "--endpoint must be an https URL, or an http URL of a loopback address, with no user, query or fragment")
	}
	return out
}

// endpointAllowed refuses an endpoint over which a request would cross a network in the clear, or that could hold a secret.
func endpointAllowed(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		ip := net.ParseIP(u.Hostname())
		return ip != nil && ip.IsLoopback()
	}
	return false
}

// client makes the S3 client from the SDK's default configuration. It reads files and the environment and makes no call: the
// credentials are fetched by the first request.
func client(ctx context.Context, o options) (*awss3.Client, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(o.region), config.WithLogger(logging.Nop{}))
	if err != nil {
		// The SDK's text can quote a line of its files, so it is not passed on.
		return nil, errors.New("the AWS configuration cannot be read (AWS_CONFIG_FILE)")
	}
	return awss3.NewFromConfig(cfg, func(opts *awss3.Options) {
		if o.endpoint != "" {
			opts.BaseEndpoint, opts.UsePathStyle = aws.String(o.endpoint), true
		}
		// The body goes plain, as atoom's own main sends it: the driver puts the SHA-256 of each write in a header itself.
		opts.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		opts.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	}), nil
}

// driver makes the driver of the options. It declares no pointer and reads and writes objects of at most objectMax bytes.
func driver(ctx context.Context, o options) (*s3.Service, error) {
	if p := o.problems(); len(p) > 0 {
		return nil, cli.Refused(p...)
	}
	api, err := client(ctx, o)
	if err != nil {
		return nil, err
	}
	svc, err := s3.New(s3.Options{
		S3: api, Bucket: o.bucket, Prefix: o.prefix, ObjectMax: objectMax,
		Logger: slog.New(redacted{slog.Default().Handler()}),
	})
	if errors.Is(err, s3.ErrOptions) {
		return nil, cli.Refused("--prefix must be empty or path segments ending in /")
	}
	return svc, err
}

// redacted replaces every error in a line of the driver by its class. The SDK's error texts name URLs and can quote what a
// credential process or a server answered, and none of that belongs in a journal.
type redacted struct{ slog.Handler }

func (h redacted) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		if err, ok := a.Value.Any().(error); ok {
			a = slog.String(a.Key, class(err))
		}
		out.AddAttrs(a)
		return true
	})
	return h.Handler.Handle(ctx, out)
}

// class says what kind of failure err is, from fixed words, the HTTP status and the S3 error code alone.
func class(err error) string {
	var (
		process *processcreds.ProviderError
		status  interface{ HTTPStatusCode() int }
		api     smithy.APIError
		dns     *net.DNSError
		op      *net.OpError
	)
	switch {
	case errors.As(err, &process):
		return "credentials: the credential process failed"
	case errors.As(err, &status) && status.HTTPStatusCode() > 0:
		s := "status " + strconv.Itoa(status.HTTPStatusCode())
		if errors.As(err, &api) && plainCode(api.ErrorCode()) {
			s += " " + api.ErrorCode()
		}
		return s
	case errors.As(err, &dns):
		return "network: the name of the endpoint does not resolve"
	case errors.As(err, &op):
		return "network: the endpoint cannot be reached"
	}
	var operation *smithy.OperationError
	if errors.As(err, &operation) {
		return "the request was not made (credentials, signing or network)"
	}
	return "failed"
}

// plainCode says whether a server's error code is a plain word, such as AccessDenied, and safe to write down.
func plainCode(code string) bool {
	if code == "" || len(code) > 64 {
		return false
	}
	for _, c := range code {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// runDriver serves the blob port on cfg until ctx ends.
func runDriver(ctx context.Context, o options, cfg rpc.ServerConfig) error {
	svc, err := driver(ctx, o)
	if err != nil {
		return err
	}
	path, h := svc.Handler(rpc.HandlerOptions(cfg)...)
	return rpc.Serve(ctx, cfg, rpc.Handler{Path: path, H: h})
}

// serverConfig is the socket of the driver: only exporter@ may call, and a request is read up to messageMax. With gid the socket is
// 0660 for that group, which the owner joins; without it 0600 for the driver's user alone.
func serverConfig(boundary, socket string, gid uint32) rpc.ServerConfig {
	cfg := rpc.ServerConfig{
		Actor:           name,
		Boundary:        boundary,
		Socket:          socket,
		Mode:            0o600,
		Allow:           rpc.OwnerOnly(owner()),
		DefaultDeadline: defaultDeadline,
		ReadMaxBytes:    messageMax,
	}
	if gid != 0 {
		cfg.Mode, cfg.GID = 0o660, gid
	}
	return cfg
}

func main() {
	cli.Main("s3", cli.Commands{Serve: serve, Check: check}, flags)
}

func flags(fs *flag.FlagSet) {
	fs.String("bucket", "", "the bucket (required)")
	fs.String("region", "", "the region of the bucket (required)")
	fs.String("prefix", "", "the key prefix of every object: empty, or path segments ending in /")
	fs.String("endpoint", "", "another S3 endpoint, for tests: https, or http on a loopback address")
	fs.Uint("socket-gid", 0, "open the socket (mode 0660) to this group, which the owner joins; 0 keeps mode 0600 for the driver's user alone")
}

func value(f cli.Flags, name string) string {
	if fl := f.Extra.Lookup(name); fl != nil {
		return fl.Value.String()
	}
	return ""
}

func optionsOf(f cli.Flags) options {
	return options{bucket: value(f, "bucket"), region: value(f, "region"), prefix: value(f, "prefix"), endpoint: value(f, "endpoint")}
}

func serve(ctx context.Context, f cli.Flags) error {
	if f.Socket == "" {
		return cli.Usage(errors.New("--socket is required"))
	}
	var gid uint64
	if g := value(f, "socket-gid"); g != "" && g != "0" {
		var err error
		if gid, err = strconv.ParseUint(g, 10, 32); err != nil {
			return cli.Usage(errors.New("--socket-gid is not a group number"))
		}
	}
	cfg := withTestCaller(serverConfig(f.Boundary, f.Socket, uint32(gid)))
	err := runDriver(ctx, optionsOf(f), cfg)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// check verifies the options and that the AWS configuration can be read. It makes no call: it starts no credential process and
// does not reach the bucket.
func check(ctx context.Context, f cli.Flags) error {
	_, err := driver(ctx, optionsOf(f))
	return err
}
