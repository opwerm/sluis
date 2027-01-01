package programsd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	sealv1alpha1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"atoom.id/common/refusal"
	"atoom.id/socket"
	"sluis.id/kits/go/subject"
)

const (
	// callTime bounds a call, whatever deadline its caller gave.
	callTime = 30 * time.Second
	// readTime and writeTime bound how long a caller may take to send its message, and to take the answer.
	readTime  = 10 * time.Second
	writeTime = 10 * time.Second
)

// call is one call of a known caller, from the gate to the end of the answer.
type call struct {
	who     identity
	method  string // the Connect method, or "unknown"
	reached bool   // the message was read: from there on the service answers
	secrets [][]byte
}

type callKey struct{}

func callFrom(ctx context.Context) *call {
	c, _ := ctx.Value(callKey{}).(*call)
	return c
}

// wipe sets the values to zero once the answer is written.
func (c *call) wipe(values ...[]byte) { c.secrets = append(c.secrets, values...) }

// methods are the calls of the contract. The path of a request is text of the caller, so a record has a name from here.
var methods = func() map[string]string {
	out := map[string]string{}
	m := sealv1alpha1.File_atoom_seal_v1alpha1_seal_proto.Services().ByName("SealService").Methods()
	for i := range m.Len() {
		name := string(m.Get(i).Name())
		out["/"+sealv1alpha1connect.SealServiceName+"/"+name] = name
	}
	return out
}()

// gate is around everything that a known caller can reach, any path included. It holds the limits of the identity, bounds the
// time of the call, sees the messages that no handler sees because they cannot be read, and clears what was opened.
//
// The answer is kept until the handler is done, so it can still be replaced when the record of a refusal fails, and so that its
// octets are in one place that is cleared.
func (s *Server) gate(next http.Handler) http.Handler {
	errs := connect.NewErrorWriter()
	refuse := func(w http.ResponseWriter, r *http.Request, err *connect.Error) {
		if errs.IsSupported(r) {
			_ = errs.Write(w, r, err)
			return
		}
		status := http.StatusBadRequest
		if err.Code() == connect.CodeUnavailable {
			status = http.StatusServiceUnavailable
		}
		w.WriteHeader(status)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		ctx, cancel := context.WithTimeout(r.Context(), callTime)
		defer cancel()
		c, err := s.callOf(ctx, r)
		if err != nil {
			refuse(w, r, err)
			return
		}
		leave, over := s.limits.enter(c.who.id)
		if over != nil {
			refuse(w, r, s.overLimit(ctx, c, over))
			return
		}
		defer leave()

		control := http.NewResponseController(w)
		_ = control.SetReadDeadline(time.Now().Add(readTime))
		body, readErr := io.ReadAll(r.Body)
		_ = control.SetReadDeadline(time.Time{})
		c.wipe(body)
		r = r.WithContext(context.WithValue(ctx, callKey{}, c))
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), failing{readErr}))

		a := answer{header: http.Header{}}
		defer func() {
			for _, b := range c.secrets {
				clear(b)
			}
			a.clear()
		}()
		if !s.contained(c, func() { next.ServeHTTP(&a, r) }) {
			a.clear()
			a = answer{header: http.Header{}}
			refuse(&a, r, waits(wordKey))
		} else if !c.reached {
			// Nobody read the message, so nobody recorded the call. What Connect answered stays, if the record is made.
			if err := s.deny(ctx, c, connect.CodeInvalidArgument, wordMessage, "", fact{why: wordMessage}); connect.CodeOf(err) == connect.CodeUnavailable {
				a.clear()
				a = answer{header: http.Header{}}
				refuse(&a, r, err)
			}
		}
		_ = control.SetWriteDeadline(time.Now().Add(writeTime))
		a.to(w)
		_ = control.Flush()
		_ = control.SetWriteDeadline(time.Time{})
	})
}

// callOf is the call of a request that the listener let in.
func (s *Server) callOf(ctx context.Context, r *http.Request) (*call, *connect.Error) {
	from, ok := socket.CallerFromContext(ctx)
	if !ok || from.Kind != socket.CallerWorkload {
		return nil, waits(wordKeys)
	}
	return s.callBy(ctx, from, r.URL.Path)
}

// callBy is the call of a caller that the listener knows, on a path that the caller wrote.
func (s *Server) callBy(ctx context.Context, from socket.Caller, path string) (*call, *connect.Error) {
	trust, err := s.cfg.trusted(ctx)
	if err != nil {
		return nil, waits(wordKeys)
	}
	w := from.Workload
	id, err := subject.ServiceAccountID(trust.domain, w.Cluster, w.Namespace, w.ServiceAccount)
	if err != nil {
		return nil, waits(wordKeys)
	}
	method := methods[path]
	if method == "" {
		method = "unknown"
	}
	return &call{method: method, who: identity{
		id: id, cluster: w.Cluster, namespace: w.Namespace, serviceAccount: w.ServiceAccount,
		pod: w.Pod, podUID: w.PodUID, proof: w.TokenID, source: sourceOf(from.Remote),
	}}, nil
}

// placeReasons are the words of a record for the limits of connections (connections.accept), apart from those of the limits of calls.
var placeReasons = map[string]string{"identity": "connections", "source": "connections_address", "all": "connections_all"}

// refusedAPlace records that a connection of a known caller found no place: the first refusal of an identity at a limit in a minute. There is
// no answer to it: the connection is closed.
func (s *Server) refusedAPlace(from socket.Caller, path, limit string) {
	ctx := context.Background()
	c, err := s.callBy(ctx, from, path)
	if err != nil {
		return // the clusters cannot be read, so the caller has no name
	}
	if o := s.limits.refuse(c.who.id, placeReasons[limit]); o.tell {
		_ = s.denyOver(ctx, c, o)
	}
}

// denyOver records a refusal over a limit, and tells the limits whether the record was written.
func (s *Server) denyOver(ctx context.Context, c *call, o *over) *connect.Error {
	out := s.deny(ctx, c, connect.CodeResourceExhausted, wordRate, "", fact{why: o.why, silent: o.silent})
	o.done(out.Code() == connect.CodeResourceExhausted) // a record that failed is another answer
	return out
}

// overLimit is the answer to a call over a limit, with Retry-After where the time is known.
func (s *Server) overLimit(ctx context.Context, c *call, o *over) *connect.Error {
	var out *connect.Error
	if o.tell {
		out = s.denyOver(ctx, c, o)
	} else {
		out = refusal.New(connect.CodeResourceExhausted, wordRate, "")
	}
	// A refusal whose record failed is another answer, and says no time.
	if o.retry > 0 && out.Code() == connect.CodeResourceExhausted {
		out.Meta().Set("Retry-After", strconv.Itoa(o.retry))
	}
	return out
}

// contained runs f and says whether it came to its end. A panic is logged by its type and by where it was, never by its value,
// which may be what was opened.
func (s *Server) contained(c *call, f func()) (whole bool) {
	defer func() {
		if v := recover(); v != nil {
			s.lines.Note("panic", logLine{"a call broke off", []any{"method", c.method, "type", fmt.Sprintf("%T", v), "at", places()}})
			whole = false
		}
	}()
	f()
	return true
}

// failing is the end of a message that was not read whole.
type failing struct{ err error }

func (f failing) Read([]byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	return 0, io.EOF
}

// answer keeps an answer until it may leave.
type answer struct {
	header http.Header
	status int
	body   []byte
}

func (a *answer) Header() http.Header { return a.header }

func (a *answer) WriteHeader(code int) {
	if a.status == 0 {
		a.status = code
	}
}

// Write keeps the octets. A slice that is too small is cleared when a larger one replaces it.
func (a *answer) Write(b []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	if need := len(a.body) + len(b); need > cap(a.body) {
		larger := make([]byte, len(a.body), max(need, 2*cap(a.body)))
		copy(larger, a.body)
		clear(a.body)
		a.body = larger
	}
	a.body = append(a.body, b...)
	return len(b), nil
}

func (a *answer) clear() { clear(a.body) }

// to writes the answer.
func (a *answer) to(w http.ResponseWriter) {
	for k, v := range a.header {
		if !strings.EqualFold(k, "Cache-Control") {
			w.Header()[k] = v
		}
	}
	if a.status != 0 {
		w.WriteHeader(a.status)
	}
	if _, err := w.Write(a.body); err != nil {
		slog.Debug("an answer was not taken", "error", err)
	}
}
