package main

// `sluis sessions` (docs/reference/cli.md): an operator lists and ends the browser sign-ins and the agent sessions of another
// person (ADR 0098, 0100).
// It calls SessionsService of `entry` at the issuer with the caller's access token for the audience `sessions`, in the
// Connect protocol's JSON form. No message holds the id of a session, and no error message holds a token or anything the
// other side wrote.
//
// `end --session N` means the entry N of the list that the caller saw, and not of the list as it is now; `end --agent N` the
// same for the list of agent sessions. `list` therefore stores the sealed handle of its answer, and `end` sends it with the
// number: `session` ends what the handle holds at that place, or refuses the handle. A number can never name a session that
// moved into the place of another.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	"sluis.id/gen/go/sluis/sessions/v2alpha1/sessionsv2alpha1connect"
	"sluis.id/kits/go/cli"
)

// sessionsAudience is the client id of the sessions service, a resource client (ADR 0051).
const sessionsAudience = "sessions"

// sessionsOut is the `sessions` member of the JSON output (cli.md, "JSON output"). The handle of a list is not in it.
type sessionsOut struct {
	Person string `json:"person"`
	// The members of `list`.
	SignIns          []signInOut `json:"sign_ins,omitempty"`
	More             bool        `json:"more,omitempty"`
	MoreApplications bool        `json:"more_applications,omitempty"`
	Unreadable       bool        `json:"unreadable,omitempty"`
	Agents           []agentOut  `json:"agents,omitempty"`
	MoreAgents       bool        `json:"more_agents,omitempty"`
	// The members of `end`.
	SignInsEnded       uint32 `json:"sign_ins_ended,omitempty"`
	ApplicationsEnded  uint32 `json:"applications_ended,omitempty"`
	AlreadyEnded       bool   `json:"already_ended,omitempty"`
	Incomplete         bool   `json:"incomplete,omitempty"`
	AgentSessionsEnded uint32 `json:"agent_sessions_ended,omitempty"`
	programsOut
}

// signInOut is one browser sign-in; Session is the number that `end --session` takes.
type signInOut struct {
	Session      int        `json:"session"`
	StartedAt    string     `json:"started_at,omitempty"`
	EndsAt       string     `json:"ends_at,omitempty"`
	ProvedAt     string     `json:"proved_at,omitempty"`
	Passkey      bool       `json:"passkey"`
	Applications []appOfOut `json:"applications,omitempty"`
	// Ended says that only what is left under the sign-in is there, ApplicationSessions of them.
	Ended               bool   `json:"ended,omitempty"`
	ApplicationSessions uint32 `json:"application_sessions,omitempty"`
}

type appOfOut struct {
	Client      string `json:"client"`
	RefreshedAt string `json:"refreshed_at,omitempty"`
}

// agentOut is one agent session; Agent is the number that `end --agent` takes.
type agentOut struct {
	Agent          int      `json:"agent"`
	Client         string   `json:"client"`
	ResourceClient string   `json:"resource_client"`
	Scopes         []string `json:"scopes,omitempty"`
	ChangingScopes []string `json:"changing_scopes,omitempty"`
	StartedAt      string   `json:"started_at,omitempty"`
	EndsAt         string   `json:"ends_at,omitempty"`
	RefreshedAt    string   `json:"refreshed_at,omitempty"`
}

// storedList is what `list` leaves for `end --session` and `end --agent`.
type storedList struct {
	List string `json:"list"`
}

func (a *app) sessionsListCommand() command {
	var issuer, person string
	return command{
		name: "sessions list",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			personFlag(fs, &person)
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 || person == "" {
				return cli.Usage(errors.New("sessions list takes --person <upstream>/<subject claim value>"))
			}
			return a.sessionsList(ctx, issuer, person, res)
		},
	}
}

func (a *app) sessionsEndCommand() command {
	var issuer, person string
	var number, agent uint32
	var all bool
	entry := func(to *uint32) func(string) error {
		return func(s string) error {
			n, err := strconv.ParseUint(s, 10, 32)
			if err != nil || n == 0 {
				return errors.New("it is a whole number from 1")
			}
			*to = uint32(n)
			return nil
		}
	}
	return command{
		name: "sessions end",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			personFlag(fs, &person)
			fs.BoolVar(&all, "all", false, "end every sign-in and agent session of the person")
			fs.Func("session", "end the sign-in with this `number` in the last sluis sessions list", entry(&number))
			fs.Func("agent", "end the agent session with this `number` in the last sluis sessions list", entry(&agent))
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			chosen := 0
			for _, c := range []bool{all, number != 0, agent != 0} {
				if c {
					chosen++
				}
			}
			if len(positional) != 0 || person == "" || chosen != 1 {
				return cli.Usage(errors.New("sessions end takes --person <upstream>/<subject claim value> and one of --session N, --agent N and --all"))
			}
			if err := a.sessionsEnd(ctx, issuer, person, number, agent, res); err != nil {
				return err
			}
			// An agent session has no session at a program, and one that had ended before told its programs then.
			if agent == 0 && !res.Sessions.AlreadyEnded {
				a.sessionsTold(ctx, issuer, person, res)
			}
			return nil
		},
	}
}

func personFlag(fs *flag.FlagSet, person *string) {
	fs.StringVar(person, "person", "", "the person, as `<upstream>/<subject claim value>`")
}

func (a *app) sessionsList(ctx context.Context, issuer, person string, res *result) error {
	var reply sessionsv2alpha1.ListResponse
	call, err := a.sessionsSignedIn(ctx, issuer)
	if err != nil {
		return err
	}
	if err := call.do(ctx, sessionsv2alpha1connect.SessionsServiceListProcedure,
		&sessionsv2alpha1.ListRequest{Person: person}, &reply); err != nil {
		return err
	}
	path, err := a.listFile(call.issuer, person)
	if err != nil {
		return err
	}
	if err := writeList(path, storedList{List: reply.GetList()}); err != nil {
		return fmt.Errorf("sessions: the list cannot be stored, so no number of it could be ended: %w", err)
	}
	out := &sessionsOut{Person: person, More: reply.GetMore(), MoreApplications: reply.GetMoreApplications(), Unreadable: reply.GetUnreadable()}
	for i, s := range reply.GetSignIns() {
		o := signInOut{
			Session: i + 1, StartedAt: kvTime(s.GetStartedAt()), EndsAt: kvTime(s.GetEndsAt()), ProvedAt: kvTime(s.GetProvedAt()),
			Passkey: s.GetPasskey(), Ended: s.GetEnded(), ApplicationSessions: s.GetApplicationSessions(),
		}
		for _, x := range s.GetApplications() {
			o.Applications = append(o.Applications, appOfOut{Client: x.GetClient(), RefreshedAt: kvTime(x.GetRefreshedAt())})
		}
		out.SignIns = append(out.SignIns, o)
	}
	out.MoreAgents = reply.GetMoreAgents()
	for i, s := range reply.GetAgents() {
		out.Agents = append(out.Agents, agentOut{
			Agent: i + 1, Client: s.GetClient(), ResourceClient: s.GetResourceClient(), Scopes: s.GetScopes(),
			ChangingScopes: s.GetChangingScopes(), StartedAt: kvTime(s.GetStartedAt()), EndsAt: kvTime(s.GetEndsAt()),
			RefreshedAt: kvTime(s.GetRefreshedAt()),
		})
	}
	res.Sessions, res.Text = out, sessionsText(out)
	return nil
}

// sessionsText is what a person reads. A client id and a scope are written quoted: the other side wrote them, and they must
// not steer the terminal.
func sessionsText(o *sessionsOut) string {
	var lines []string
	if len(o.SignIns) == 0 {
		lines = append(lines, "no browser sign-ins")
	}
	for _, s := range o.SignIns {
		how := "identity provider"
		if s.Passkey {
			how = "passkey"
		}
		if s.Ended {
			lines = append(lines, fmt.Sprintf("%d  started %s, has ended; %d sessions of applications and devices are left under it", s.Session, s.StartedAt, s.ApplicationSessions))
		} else {
			lines = append(lines, fmt.Sprintf("%d  started %s, ends %s, proved %s (%s)", s.Session, s.StartedAt, s.EndsAt, s.ProvedAt, how))
		}
		for _, x := range s.Applications {
			lines = append(lines, fmt.Sprintf("     %s renewed %s", strconv.Quote(x.Client), x.RefreshedAt))
		}
	}
	if o.More {
		lines = append(lines, "the person has more sign-ins than are listed; --all ends them too")
	}
	if o.MoreApplications {
		lines = append(lines, "not every application is listed")
	}
	if o.Unreadable {
		lines = append(lines, "some records of sign-ins cannot be read and are not listed; they admit no browser")
	}
	switch {
	case len(o.Agents) > 0:
		lines = append(lines, "agent sessions (signing out does not end them):")
	case !o.MoreAgents:
		lines = append(lines, "no agent sessions")
	}
	for _, s := range o.Agents {
		lines = append(lines, fmt.Sprintf("%d  %s at %s, allowed %s, last used %s, ends %s", s.Agent, strconv.Quote(s.Client),
			strconv.Quote(s.ResourceClient), s.StartedAt, s.RefreshedAt, s.EndsAt))
		for _, name := range s.Scopes {
			mark := ""
			if slices.Contains(s.ChangingScopes, name) {
				mark = " (changes things)"
			}
			lines = append(lines, "     "+strconv.Quote(name)+mark)
		}
	}
	if o.MoreAgents {
		lines = append(lines, "not every agent session is listed; --all ends them too")
	}
	return strings.Join(lines, "\n")
}

// sessionsEnd ends the sign-in number or the agent session agent of the stored list, or everything when both are 0.
func (a *app) sessionsEnd(ctx context.Context, issuer, person string, number, agent uint32, res *result) error {
	call, err := a.sessionsSignedIn(ctx, issuer)
	if err != nil {
		return err
	}
	path, err := a.listFile(call.issuer, person)
	if err != nil {
		return err
	}
	all := number == 0 && agent == 0
	req := &sessionsv2alpha1.EndRequest{Person: person, All: all}
	if !all {
		stored, err := readList(path)
		if errors.Is(err, os.ErrNotExist) {
			return sessionsRefused("sessions.no_list", "there is no list to take the number from: run sluis sessions list first")
		}
		if err != nil {
			return err
		}
		req.Session, req.Agent, req.List = number, agent, stored.List
	}
	var reply sessionsv2alpha1.EndResponse
	if err := call.do(ctx, sessionsv2alpha1connect.SessionsServiceEndProcedure, req, &reply); err != nil {
		return err
	}
	if all {
		// Its numbers name sessions that are gone; a file that stays is refused by its age.
		_ = os.Remove(path)
	}
	res.Sessions = &sessionsOut{
		Person: person, SignInsEnded: reply.GetSignInsEnded(), ApplicationsEnded: reply.GetApplicationsEnded(),
		AlreadyEnded: reply.GetAlreadyEnded(), Incomplete: reply.GetIncomplete(), AgentSessionsEnded: reply.GetAgentSessionsEnded(),
	}
	res.Text = endedText(reply.GetSignInsEnded(), reply.GetApplicationsEnded(), reply.GetAgentSessionsEnded())
	if reply.GetAlreadyEnded() {
		res.Text = "that sign-in had already ended"
		if agent != 0 {
			res.Text = "that agent session had already ended"
		}
	}
	if reply.GetIncomplete() {
		return errors.New("sessions: not everything ended, run it again (" + res.Text + ")")
	}
	return nil
}

// sessionsTold adds which programs were told to what an end says (persons_logouts.go).
func (a *app) sessionsTold(ctx context.Context, issuer, person string, res *result) {
	call, err := a.personsSignedIn(ctx, issuer)
	if err != nil {
		res.Sessions.ProgramsNotShown = err.Error()
		res.Text += "\nwhich programs were told is not shown: " + err.Error()
		return
	}
	var programs string
	programs, res.Sessions.programsOut = a.told(ctx, &personsSignIn{a: a, issuer: issuer, call: call}, person)
	res.Text += "\n" + programs
}

// endedText says what an end ended.
func endedText(signIns, applications, agents uint32) string {
	return fmt.Sprintf("ended: %d browser sign-ins, %d sessions of applications and devices, %d agent sessions",
		signIns, applications, agents)
}

// sessionsCall is a signed-in caller of an operator's service over another person, SessionsService or PersonsService
// (persons.go): the issuer of the sign-in and the token for the audience.
type sessionsCall struct {
	a             *app
	issuer, token string
	base          string
	// words begins an error of the call, failure says what a refusal means and limit is the most bytes of an answer.
	words   string
	failure func(status int, answer []byte) error
	limit   int
}

func (a *app) sessionsSignedIn(ctx context.Context, issuer string) (*sessionsCall, error) {
	e, set, err := a.accessToken(ctx, issuer, sessionsAudience, "")
	if err != nil {
		return nil, err
	}
	base, err := checkEndpoint(set.Issuer)
	if err != nil {
		return nil, refused("cache.issuer")
	}
	return &sessionsCall{
		a: a, issuer: set.Issuer, token: e.AccessToken, base: strings.TrimSuffix(base.String(), "/"),
		words: "sessions", failure: sessionsFailure, limit: maxBody,
	}, nil
}

// do makes one call. It is sent once: `end` says in its answer what was done, and a person who got none lists again.
func (c *sessionsCall) do(ctx context.Context, procedure string, req, reply proto.Message) error {
	body, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(req)
	if err != nil {
		// The message of the encoder may quote a field.
		return cli.Usage(errors.New("the arguments must be UTF-8"))
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+procedure, bytes.NewReader(body))
	if err != nil {
		return errors.New(c.words + ": cannot make the request")
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Accept", "application/json")
	hr.Header.Set("Authorization", "Bearer "+c.token)
	// A redirect would carry the token to another address, so none is followed.
	hc := *c.a.hc
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(hr)
	if err != nil {
		return fmt.Errorf("%s: %w", c.words, urlErrorWithoutURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, int64(c.limit)+1))
	switch {
	case err != nil:
		return errors.New(c.words + ": the answer was cut off")
	case len(answer) > c.limit:
		return errors.New(c.words + ": the answer is too large")
	case resp.StatusCode != http.StatusOK:
		return c.failure(resp.StatusCode, answer)
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(answer, reply); err != nil {
		return errors.New(c.words + ": the answer is not what the service gives")
	}
	return nil
}

// sessionsFailure says in plain words what a refusal of `entry` means. Of the answer only the Connect code is read, and
// only to tell apart the two codes that share the status 400.
func sessionsFailure(status int, answer []byte) error {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(answer, &p)
	switch status {
	case http.StatusBadRequest:
		if p.Code == "failed_precondition" {
			return sessionsRefused("sessions.list_changed", "the list is too old or not yours: run sluis sessions list again")
		}
		return sessionsRefused("sessions.invalid", "sluis refused the request: check --person")
	case http.StatusUnauthorized:
		return sessionsRefused("sessions.token", "sluis refused the token: sign in again with sluis login")
	case http.StatusForbidden:
		return sessionsRefused("sessions.denied",
			"not allowed: policy does not give you this on the person; some rules need a fresh sluis login")
	case http.StatusNotFound:
		return errors.New("sessions: sluis knows no person by this account")
	case http.StatusTooManyRequests:
		return errors.New("sessions: too many requests: try again later")
	case http.StatusNotImplemented:
		return errors.New("sessions: this sluis does not serve the command")
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return errors.New("sessions: sluis cannot answer now; run sluis sessions list to see what is left")
	default:
		return fmt.Errorf("sessions: sluis answered %d", status)
	}
}

// sessionsRefused is a refusal (exit 3) with words for a person and the reason of the JSON output.
func sessionsRefused(reason, message string) error {
	return &refusal{error: fmt.Errorf("%s: %w", message, cli.ErrRefused), reasons: []string{reason}}
}

// listFile is the file of the last list of a person at an issuer. It is beside the token directory and not in it: a file
// there is a sign-in.
func (a *app) listFile(issuer, person string) (string, error) {
	dir, err := a.cacheDir()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(issuer + "\x00" + person))
	return filepath.Join(filepath.Dir(dir), "sessions", hex.EncodeToString(sum[:16])+".json"), nil
}

// writeList stores a list as writeSet stores a token set: a directory of mode 0700, a file of mode 0600 renamed into
// place.
func writeList(path string, l storedList) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkDir(dir); err != nil {
		return err
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*") // mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// readList reads a stored list, with the checks of readSet.
func readList(path string) (storedList, error) {
	var l storedList
	if err := checkDir(filepath.Dir(path)); err != nil {
		return l, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the path is the cache directory and a hash
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return l, refused("cache.type")
		}
		return l, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	switch {
	case err != nil:
		return l, err
	case !st.Mode().IsRegular():
		return l, refused("cache.type")
	case st.Mode().Perm()&0o077 != 0:
		return l, refused("cache.mode")
	}
	if err := json.NewDecoder(io.LimitReader(f, maxBody)).Decode(&l); err != nil {
		return l, errors.New("the stored list is not JSON: run sluis sessions list again")
	}
	return l, nil
}
