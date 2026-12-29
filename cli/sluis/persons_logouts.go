package main

// `sluis persons logouts` (docs/reference/cli.md): at which programs a session of a person ended in the last 24 hours, and
// whether sluis told each of them (ADR 0108). `persons hold`, `persons remove-passkey` and `sessions end` show the same after
// they ended something, and wait a short time for the first answers of the programs. The wait is here and in no service.
//
// A list that cannot be had never changes what a command says that it did, nor its exit code.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	"sluis.id/gen/go/sluis/sessions/v2alpha1/sessionsv2alpha1connect"
	"sluis.id/kits/go/cli"
)

const (
	// toldWait is how long a command waits for the programs. The first pause between two questions is toldFirst, each next one is
	// that much longer, and none is longer than toldMost: five questions at most, because each one leaves an audit record.
	toldWait  = 10 * time.Second
	toldFirst = time.Second
	toldMost  = 3 * time.Second
)

// The states of a session at a program, as the service names them.
const (
	stateTold       = "told"
	stateNotReached = "not_reached"
	stateGivenUp    = "given_up"
	stateNoAddress  = "no_address"
)

// worstFirst is the order in which an operator looks at the programs. A state that this build does not know comes before all.
var worstFirst = []string{stateGivenUp, stateNoAddress, stateNotReached, stateTold}

// programsOut is the part of the JSON output that says which programs were told (cli.md, "JSON output").
type programsOut struct {
	// Programs is a list also when no session of the person ended at a program.
	Programs     []programOut `json:"programs,omitzero"`
	MorePrograms bool         `json:"more_programs,omitempty"`
	// ProgramsNotShown says why there is no list, after something was ended.
	ProgramsNotShown string `json:"programs_not_shown,omitempty"`
}

// programOut is one program. State is the worst state of the sessions that ended there, and SessionsInState says how many have
// it; the attempts and the times are those of these sessions.
type programOut struct {
	Client          string `json:"client"`
	State           string `json:"state"`
	Sessions        int    `json:"sessions"`
	SessionsInState int    `json:"sessions_in_state"`
	Attempts        uint32 `json:"attempts,omitempty"`
	EndedAt         string `json:"ended_at,omitempty"`
	DecidedAt       string `json:"decided_at,omitempty"`
	NextAttempt     string `json:"next_attempt,omitempty"`
}

func (a *app) personsLogoutsCommand() command {
	var issuer, person string
	var l localFlags
	return command{
		name: "persons logouts",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			personFlag(fs, &person)
			l.add(fs)
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 || person == "" {
				return cli.Usage(errors.New("persons logouts takes --person <upstream>/<subject claim value>"))
			}
			way, err := a.personsWay(ctx, issuer, l)
			if err != nil {
				return err
			}
			reply, err := way.logouts(ctx, person)
			if err != nil {
				return err
			}
			out := &personsOut{Person: person, programsOut: programsOf(reply)}
			res.Persons, res.Text = out, programsText(out.programsOut)
			return nil
		},
	}
}

func (p *personsSignIn) logouts(ctx context.Context, person string) (*sessionsv2alpha1.ListLogoutsResponse, error) {
	call := *p.call
	call.failure = logoutsFailure
	var reply sessionsv2alpha1.ListLogoutsResponse
	err := call.do(ctx, sessionsv2alpha1connect.SessionsServiceListLogoutsProcedure, &sessionsv2alpha1.ListLogoutsRequest{Person: person}, &reply)
	return &reply, err
}

func (p *personsSignIn) logoutsCommand(person string) string {
	return "sluis persons logouts --person " + strconv.Quote(person)
}

func (p *personsRoot) logouts(ctx context.Context, person string) (*sessionsv2alpha1.ListLogoutsResponse, error) {
	r, err := p.sessions.ListLogouts(ctx, connect.NewRequest(&sessionsv2alpha1.ListLogoutsRequest{Person: person}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeInvalidArgument {
			return nil, errLogoutsInvalid
		}
		return nil, personsLocalError(err, p.socket)
	}
	return r.Msg, nil
}

func (p *personsRoot) logoutsCommand(person string) string {
	which := "--socket " + p.socket
	if p.boundary != "" {
		which = "--boundary " + p.boundary
	}
	return "sluis persons logouts --local " + which + " --person " + strconv.Quote(person)
}

// errLogoutsInvalid is the refusal of a request that names no person.
var errLogoutsInvalid = sessionsRefused("persons.invalid", "sluis refused the request: check --person")

// logoutsFailure is personsFailure for the list of programs: its right is that of a list of sign-ins.
func logoutsFailure(status int, answer []byte) error {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(answer, &p)
	switch {
	case status == http.StatusBadRequest && p.Code != "failed_precondition":
		return errLogoutsInvalid
	case status == http.StatusForbidden:
		return sessionsRefused("persons.denied",
			"not allowed: policy does not let you list the sign-ins of this person; some rules need a fresh sluis login")
	}
	return personsFailure(status, answer)
}

// told asks which programs were told after sign-ins of the person ended, until no program waits for its notice or toldWait has
// passed. It returns the lines to print and what goes into the JSON output, and never an error: what was ended stays ended.
func (a *app) told(ctx context.Context, way personsWay, person string) (string, programsOut) {
	until := a.now().Add(toldWait)
	// A service that does not answer holds the command no longer than programs that do not.
	ctx, stop := context.WithTimeout(ctx, toldWait)
	defer stop()

	var last *sessionsv2alpha1.ListLogoutsResponse
	var failed error
	said := false
	for pause := toldFirst; ; pause = min(pause+toldFirst, toldMost) {
		reply, err := way.logouts(ctx, person)
		if err != nil {
			failed = err
			break
		}
		last = reply
		if !anyWaits(reply) || !a.now().Add(pause).Before(until) {
			break
		}
		if !a.jsonOut && !said {
			said = true
			_, _ = fmt.Fprintf(a.stderr, "it is done; waiting up to %d seconds for the programs to answer\n", int(toldWait/time.Second))
		}
		if a.pause(ctx, pause) != nil {
			break
		}
	}
	if last == nil {
		why := failed.Error()
		if errors.Is(failed, context.DeadlineExceeded) {
			why = "sluis did not answer in time"
		}
		return "which programs were told is not shown: " + why + "\nthis command shows it: " + way.logoutsCommand(person),
			programsOut{ProgramsNotShown: why}
	}
	out := programsOf(last)
	text := programsText(out)
	if anyWaits(last) {
		text += "\nsluis goes on trying; this command shows the rest: " + way.logoutsCommand(person)
	}
	return text, out
}

// anyWaits says whether a program still has to be told.
func anyWaits(r *sessionsv2alpha1.ListLogoutsResponse) bool {
	return slices.ContainsFunc(r.GetLogouts(), func(l *sessionsv2alpha1.Logout) bool { return l.GetState() == stateNotReached })
}

// programsOf makes one entry for each program, the worst state first.
func programsOf(r *sessionsv2alpha1.ListLogoutsResponse) programsOut {
	byClient := map[string][]*sessionsv2alpha1.Logout{}
	for _, l := range r.GetLogouts() {
		byClient[l.GetClient()] = append(byClient[l.GetClient()], l)
	}
	out := programsOut{Programs: []programOut{}, MorePrograms: r.GetMore()}
	for client, list := range byClient {
		worst := slices.MinFunc(list, func(a, b *sessionsv2alpha1.Logout) int { return compareStates(a.GetState(), b.GetState()) }).GetState()
		p := programOut{Client: client, State: worst, Sessions: len(list)}
		var ended, decided, next *timestamppb.Timestamp
		for _, l := range list {
			if l.GetState() != worst {
				continue
			}
			p.SessionsInState++
			p.Attempts = max(p.Attempts, l.GetAttempts())
			ended, decided = later(ended, l.GetEndedAt()), later(decided, l.GetDecidedAt())
			if at := l.GetNextAttempt(); at != nil && (next == nil || at.AsTime().Before(next.AsTime())) {
				next = at
			}
		}
		p.EndedAt, p.DecidedAt, p.NextAttempt = kvTime(ended), kvTime(decided), kvTime(next)
		out.Programs = append(out.Programs, p)
	}
	slices.SortFunc(out.Programs, func(a, b programOut) int {
		return cmp.Or(compareStates(a.State, b.State), strings.Compare(a.Client, b.Client))
	})
	return out
}

func compareStates(a, b string) int {
	return cmp.Or(slices.Index(worstFirst, a)-slices.Index(worstFirst, b), strings.Compare(a, b))
}

func later(a, b *timestamppb.Timestamp) *timestamppb.Timestamp {
	if a == nil || (b != nil && b.AsTime().After(a.AsTime())) {
		return b
	}
	return a
}

// programsText is what a person reads: one line for each program. The words are those of ADR 0108.
func programsText(o programsOut) string {
	if len(o.Programs) == 0 && !o.MorePrograms {
		return "no session of this person ended at a program in the last 24 hours"
	}
	lines := []string{"programs where a session of this person ended in the last 24 hours:"}
	for _, p := range o.Programs {
		line := "  " + shown(p.Client) + "  " + stateText(p)
		switch {
		case p.SessionsInState != p.Sessions:
			line += fmt.Sprintf(" (%d of %d sessions)", p.SessionsInState, p.Sessions)
		case p.Sessions > 1:
			line += fmt.Sprintf(" (%d sessions)", p.Sessions)
		}
		lines = append(lines, line)
	}
	if o.MorePrograms {
		lines = append(lines, "not every program is listed")
	}
	return strings.Join(lines, "\n")
}

func stateText(p programOut) string {
	at := "" // an item that an older session decided has no time
	if p.DecidedAt != "" {
		at = " " + p.DecidedAt
	}
	switch p.State {
	case stateTold:
		return "told" + at
	case stateNotReached:
		if p.Attempts == 0 {
			return "not reached yet: the first attempt is still to come"
		}
		return fmt.Sprintf("not reached yet: attempts %d, the next one at %s", p.Attempts, p.NextAttempt)
	case stateGivenUp:
		return fmt.Sprintf("given up%s, attempts %d: end the session at the program", at, p.Attempts)
	case stateNoAddress:
		return "no logout address: it was not told, and its session lives until its own limit"
	default:
		return "state " + shown(p.State) + ", which this sluis does not know: use a newer one"
	}
}
