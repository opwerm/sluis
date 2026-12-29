package main

// The --local form of `sluis persons` (docs/reference/cli.md, "The --local form"; ADR 0105): root on a node where `session`
// runs holds a person, releases one, lists who is held, lists and removes the passkeys of a person, or lists the programs that were
// told of the end of a session (persons_logouts.go), over the admin socket of `session` on that node. It is for the day on which
// no operator can sign in, or the only operator's account is the stolen one. So this form reads no sign-in, asks no issuer and
// opens no browser: nothing in this file has a token to send.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"

	"connectrpc.com/connect"

	krefusal "atoom.id/common/refusal"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	"sluis.id/gen/go/sluis/persons/v2alpha1/personsv2alpha1connect"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	"sluis.id/gen/go/sluis/sessions/v2alpha1/sessionsv2alpha1connect"
	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/rpc"
)

// sessionRunPrefix is the run directory of `session`: <prefix>/<boundary>/admin.sock.
const sessionRunPrefix = "/run/sluis/session"

// localFlags are the flags of the --local form that every persons command has.
type localFlags struct {
	local  bool
	socket string
}

func (l *localFlags) add(fs *flag.FlagSet) {
	fs.BoolVar(&l.local, "local", false, "ask session on this node, as root and without a sign-in; name the boundary with --boundary")
	fs.StringVar(&l.socket, "socket", "", "with --local, session's admin socket; by default "+sessionRunPrefix+"/<boundary>/admin.sock")
}

// check refuses a mix of the two forms: a command either has a sign-in or is root on a node, and never both.
func (l *localFlags) check(issuer string) error {
	switch {
	case l.local && issuer != "":
		return cli.Usage(errors.New("--local uses no sign-in, so it takes no --issuer"))
	case !l.local && l.socket != "":
		return cli.Usage(errors.New("--socket is for --local"))
	}
	return nil
}

// personsWay is how a persons command reaches sluis: with the caller's token at the issuer, or as root on a node.
type personsWay interface {
	hold(ctx context.Context, person, reason string) (*personsv2alpha1.HoldResponse, error)
	release(ctx context.Context, person string) (*personsv2alpha1.ReleaseResponse, error)
	holds(ctx context.Context) (*personsv2alpha1.ListHoldsResponse, error)
	passkeys(ctx context.Context, person string) (*personsv2alpha1.ListPasskeysResponse, error)
	removePasskey(ctx context.Context, person, passkey string) (*personsv2alpha1.RemovePasskeyResponse, error)
	// end ends the sign-ins and agent sessions of the person once. The answer is nil when nothing is known of it.
	end(ctx context.Context, person string) (*sessionsOut, error)
	// logouts lists where a session of the person ended, and logoutsCommand is the command that shows it.
	logouts(ctx context.Context, person string) (*sessionsv2alpha1.ListLogoutsResponse, error)
	logoutsCommand(person string) string
	// endAgain says how a person ends what a hold left, and endAfterRemoval what the removal of a passkey left.
	endAgain(person string) string
	endAfterRemoval(person string) string
	// listCommand is the command that shows who is held, and passkeysCommand the one that shows the passkeys of a person.
	listCommand() string
	passkeysCommand() string
}

// personsWay picks the way of the flags. The --local form never comes to the code that reads a sign-in.
func (a *app) personsWay(ctx context.Context, issuer string, l localFlags) (personsWay, error) {
	if err := l.check(issuer); err != nil {
		return nil, err
	}
	if !l.local {
		call, err := a.personsSignedIn(ctx, issuer)
		if err != nil {
			return nil, err
		}
		return &personsSignIn{a: a, issuer: issuer, call: call}, nil
	}
	boundary := "" // stays empty with --socket, which then names the node's session by itself
	if l.socket == "" {
		if a.boundary == "" || !validBoundary(a.boundary) {
			return nil, cli.Usage(errors.New("name the boundary with --boundary"))
		}
		boundary = a.boundary
		l.socket = filepath.Join(sessionRunPrefix, boundary, "admin.sock")
	}
	hc, url := rpc.Dial(l.socket)
	return &personsRoot{
		socket:   l.socket,
		boundary: boundary,
		persons:  personsv2alpha1connect.NewPersonsServiceClient(hc, url, rpc.ClientOptions()...),
		sessions: sessionsv2alpha1connect.NewSessionsServiceClient(hc, url, rpc.ClientOptions()...),
	}, nil
}

// personsRoot is root on a node. The boundary is empty when the command line named the socket.
type personsRoot struct {
	socket   string
	boundary string
	persons  personsv2alpha1connect.PersonsServiceClient
	sessions sessionsv2alpha1connect.SessionsServiceClient
}

func (p *personsRoot) hold(ctx context.Context, person, reason string) (*personsv2alpha1.HoldResponse, error) {
	r, err := p.persons.Hold(ctx, connect.NewRequest(&personsv2alpha1.HoldRequest{Person: person, Reason: reason}))
	if err != nil {
		return nil, personsLocalError(err, p.socket)
	}
	return r.Msg, nil
}

func (p *personsRoot) release(ctx context.Context, person string) (*personsv2alpha1.ReleaseResponse, error) {
	r, err := p.persons.Release(ctx, connect.NewRequest(&personsv2alpha1.ReleaseRequest{Person: person}))
	if err != nil {
		return nil, personsLocalError(err, p.socket)
	}
	return r.Msg, nil
}

func (p *personsRoot) holds(ctx context.Context) (*personsv2alpha1.ListHoldsResponse, error) {
	r, err := p.persons.ListHolds(ctx, connect.NewRequest(&personsv2alpha1.ListHoldsRequest{}))
	if err != nil {
		return nil, personsLocalError(err, p.socket)
	}
	return r.Msg, nil
}

func (p *personsRoot) end(ctx context.Context, person string) (*sessionsOut, error) {
	r, err := p.sessions.End(ctx, connect.NewRequest(&sessionsv2alpha1.EndRequest{Person: person, All: true}))
	if err != nil {
		return nil, personsLocalError(err, p.socket)
	}
	o := &sessionsOut{
		Person: person, SignInsEnded: r.Msg.GetSignInsEnded(), ApplicationsEnded: r.Msg.GetApplicationsEnded(),
		Incomplete: r.Msg.GetIncomplete(), AgentSessionsEnded: r.Msg.GetAgentSessionsEnded(),
	}
	if o.Incomplete {
		return o, errors.New("not everything ended")
	}
	return o, nil
}

func (p *personsRoot) endAgain(string) string {
	return "run the same command again: the hold and its first reason stay"
}

func (p *personsRoot) listCommand() string { return "sluis persons holds --local" }

// personsLocalError says in plain words what a failure on the admin socket means and what to do. It holds the path of the
// socket and names that `session` gives to its steps, and never an account or a reason.
func personsLocalError(err error, socket string) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("persons: %w (%s): run it as root on a node where session runs, with the --boundary of that node",
			errNoSessionSocket, socket)
	case errors.Is(err, fs.ErrPermission):
		return sessionsRefused("persons.not_root", "the admin socket of session is for root only: run it as root")
	}
	reason, answered := krefusal.Reason(err)
	switch code := connect.CodeOf(err); code {
	case connect.CodePermissionDenied:
		if !answered {
			return sessionsRefused("persons.not_root", "the admin socket of session is for root only: run it as root")
		}
		return sessionsRefused("persons.denied", "session or policy refused the call of root on this node")
	case connect.CodeInvalidArgument:
		return sessionsRefused("persons.invalid", "sluis refused the request: check --person and --reason")
	case connect.CodeNotFound:
		return errNoSuchPerson
	case connect.CodeAborted:
		return errors.New("persons: the hold was changed while this ran")
	case connect.CodeUnimplemented:
		return errors.New("persons: session on this node does not serve the command")
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded:
		if !answered {
			return fmt.Errorf("persons: session does not answer at %s: is it running on this node?", socket)
		}
		return fmt.Errorf("persons: session cannot do it now, because this failed: %s", strconv.Quote(reason))
	default:
		return fmt.Errorf("persons: session answered %s", code)
	}
}

// errNoSessionSocket is the error of a node that has no admin socket of session: session does not run here, or it runs
// without one.
var errNoSessionSocket = errors.New("session has no admin socket on this host")
