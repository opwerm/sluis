package programsd

import (
	"cmp"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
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

// The limits of a connection of the port (atoom.id/socket, "The limits of a connection"). All are set here, so that a default of
// atoom's is not what holds.
const (
	// maxStreams is how many streams one connection has open at once. A program makes callsAtOnce calls at most.
	maxStreams = 16
	// maxFrame is the largest HTTP/2 frame that is read.
	maxFrame = 16 << 10
	// receiveWindow is what is held of the messages of one connection before they are read.
	receiveWindow = 256 << 10
	// answerTimeout is how long an answer may make no progress before it is ended.
	answerTimeout = 30 * time.Second
	// maxUnaccepted is how many connections without an accepted token have a place at once.
	maxUnaccepted = 32
	// acceptTimeout is how long a connection has to be accepted.
	acceptTimeout = 10 * time.Second
)

// Listen is where the actor listens, and with which certificate. The files are read again while it runs.
type Listen struct {
	Address           string // an IP address and a port
	CertFile, KeyFile string // PEM
	// OpenPort makes the actor open the address itself, in place of the port that systemd hands over. It then has a network of
	// its own. It is for tests, and no unit sets it.
	OpenPort bool
}

// Missing says that a part is not given.
func (l Listen) Missing() bool { return l.Address == "" || l.CertFile == "" || l.KeyFile == "" }

// certificateOK says whether the certificate and its key belong together and are valid now.
func (l Listen) certificateOK(now time.Time) bool {
	pair, err := tls.LoadX509KeyPair(l.CertFile, l.KeyFile)
	return err == nil && pair.Leaf != nil && !now.Before(pair.Leaf.NotBefore) && !now.After(pair.Leaf.NotAfter)
}

// listen makes the TLS listener over an open port (open), which it bounds. After an error the port is still open.
//
// The listener admits every caller with a good token. What it refuses is permission_denied, which stops a program for good, and
// here nobody knows yet whether the configuration is loaded: rights are decided in the handler alone. Its rule for callers is where
// a connection becomes one with an accepted token, and takes a place.
func (s *Server) listen(l Listen, port net.Listener) (*bound, error) {
	open := newConnections()
	conf := tlsConfig(l, s.auth, s.lines)
	conf.AcceptTimeout = cmp.Or(s.accept, conf.AcceptTimeout)
	conf.Listener = &bounded{Listener: port, open: open}
	conf.Allow = socket.AllowCaller(func(c socket.Caller, path string) string {
		w := c.Workload
		over, unserved := open.accept(c.Remote, account{w.Cluster, w.Namespace, w.ServiceAccount})
		if over != "" {
			full(s.lines, over, c.Remote)
			s.refusedAPlace(c, path, over)
			_ = unserved.Close() // after the record, which the refusal waits for as every other does
		}
		return ""
	})
	b, err := socket.ListenTLS(conf)
	if err != nil {
		return nil, err
	}
	return &bound{Bound: b, open: open}, nil
}

// bound is the listener of the port with its connections.
type bound struct {
	*socket.Bound
	open *connections
}

// Serve serves h to the connections that have a place.
func (b *bound) Serve(ctx context.Context, path string, h http.Handler) error {
	return b.Bound.Serve(ctx, path, b.open.placedOnly(h))
}

// tlsConfig is the configuration of the port, without the port itself and the rule for callers, which listen sets.
func tlsConfig(l Listen, auth socket.Authenticator, lines *rpc.Limiter) socket.TLSConfig {
	return socket.TLSConfig{
		CertFile: l.CertFile, KeyFile: l.KeyFile,
		Authenticator:   auth,
		DefaultDeadline: defaultDeadline,
		ReadMaxBytes:    maxMessage,

		MaxConcurrentStreams: maxStreams,
		MaxReadFrameSize:     maxFrame,
		ReceiveWindow:        receiveWindow,
		AnswerTimeout:        answerTimeout,
		MaxUnaccepted:        maxUnaccepted,
		AcceptTimeout:        acceptTimeout,

		OnRefused: func(r socket.Refused) {
			lines.Note("token/"+r.Detail, logLine{"a caller was not let in", []any{"why", r.Detail, "source", sourceOf(r.Caller.Remote)}})
		},
		Logger: slog.New(quiet{slog.Default().Handler()}),
	}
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
