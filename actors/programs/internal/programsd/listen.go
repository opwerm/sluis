package programsd

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"time"

	"atoom.id/socket"
	"sluis.id/kits/go/rpc"
)

const (
	// maxMessage is the most octets of one message.
	maxMessage = 64 << 10
	// defaultDeadline is the deadline of a call that carries none.
	defaultDeadline = callTime
)

// Listen is where the actor listens, and with which certificate. The files are read again while it runs.
type Listen struct {
	Address           string // host:port
	CertFile, KeyFile string // PEM
}

// Missing says that a part is not given.
func (l Listen) Missing() bool { return l.Address == "" || l.CertFile == "" || l.KeyFile == "" }

// certificateOK says whether the certificate and its key belong together and are valid now.
func (l Listen) certificateOK(now time.Time) bool {
	pair, err := tls.LoadX509KeyPair(l.CertFile, l.KeyFile)
	return err == nil && pair.Leaf != nil && !now.Before(pair.Leaf.NotBefore) && !now.After(pair.Leaf.NotAfter)
}

// listen opens the port. It is the one place that knows how: when atoom's listener takes a port that systemd opened, only this
// function changes, and mayListen goes.
//
// The listener admits every caller with a good token. What it refuses is permission_denied, which stops a program for good, and
// here nobody knows yet whether the configuration is loaded: rights are decided in the handler alone.
func listen(l Listen, auth socket.Authenticator, lines *rpc.Limiter) (*socket.Bound, error) {
	if l.Missing() {
		return nil, errors.New("programs needs an address, a certificate and its key")
	}
	return socket.ListenTLS(socket.TLSConfig{
		Listen: l.Address, CertFile: l.CertFile, KeyFile: l.KeyFile,
		Authenticator:   auth,
		Allow:           socket.AllowCaller(func(socket.Caller, string) string { return "" }),
		DefaultDeadline: defaultDeadline,
		ReadMaxBytes:    maxMessage,
		OnRefused: func(r socket.Refused) {
			lines.Note("token/"+r.Detail, logLine{"a caller was not let in", []any{"why", r.Detail, "source", sourceOf(r.Caller.Remote)}})
		},
		Logger: slog.New(quiet{slog.Default().Handler()}),
	})
}

// quiet drops the listener's own line for each refused call: whoever reaches the port could fill the journal with it. OnRefused
// logs the same with a limit.
type quiet struct{ slog.Handler }

func (q quiet) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "call refused" {
		return nil
	}
	return q.Handler.Handle(ctx, r)
}

func (q quiet) WithAttrs(a []slog.Attr) slog.Handler { return quiet{q.Handler.WithAttrs(a)} }
func (q quiet) WithGroup(n string) slog.Handler      { return quiet{q.Handler.WithGroup(n)} }

// limited is the output of the standard logger, where net/http writes a line for each handshake that failed.
type limited struct{ lines *rpc.Limiter }

func (l limited) Write(b []byte) (int, error) {
	l.lines.Note("handshake", logLine{"a connection failed", nil})
	return len(b), nil
}
