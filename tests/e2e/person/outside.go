package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The outside variant of the local installation (`SLUIS_LOCAL_OUTSIDE=1 just local-up`, then `just local-outside-smoke`):
// a stand-in for the tunnel's connector listens in front of entry's second socket (deploy/local/compose.outside.yaml).

const (
	connectorService = "edge-connector"
	connectorID      = "61029"
	connectorUser    = "sluis-edge-connector-" + boundary
	outsideSocket    = "/run/sluis/entry/" + boundary + "-outside.sock"
	addressHeader    = "Cf-Connecting-Ip"
)

// answer is what a request got, without what differs from one request to the next.
type answer struct {
	status int
	header string
	body   string
}

// plain sends one request as it is and follows no redirect.
func plain(ctx context.Context, hc *http.Client, method, address string, header http.Header) (answer, error) {
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, method, address, http.NoBody)
	if err != nil {
		return answer{}, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := c.Do(req)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if err != nil {
		return answer{}, err
	}
	body := string(b)
	var lines []string
	for k, v := range res.Header {
		switch {
		case k == "Date":
		case strings.Contains(k, "Correlation"):
			body = strings.ReplaceAll(body, strings.Join(v, ""), "ID")
		default:
			lines = append(lines, k+": "+strings.Join(v, ", "))
		}
	}
	slices.Sort(lines)
	return answer{status: res.StatusCode, header: strings.Join(lines, "\n"), body: body}, nil
}

// homeOnlyRoute is a row of entry's route table that the edge connector's socket does not serve.
type homeOnlyRoute struct {
	name, method, path string
	// control says that the identity front at home serves this path, so that its answer there is not "no such path".
	control bool
}

var (
	routeRow      = regexp.MustCompile(`(?m)^\s+(\w+): (\w+), (.+?), \[(\w+)[^\]]*\] "[^"]*", route: [^,]+, (Outside|HomeOnly);$`)
	patternOfPath = regexp.MustCompile(`^(Exact|Prefix)\((.+)\)$`)
)

// homeOnlyRoutes reads the rows marked HomeOnly from the route table itself, actors/entry/src/routes.rs, so that a row
// added there is asked for here too. It fails on a row that it cannot read, and on a pattern it has no path for.
func homeOnlyRoutes(root string) ([]homeOnlyRoute, error) {
	src := filepath.Join(root, "actors", "entry", "src")
	b, err := os.ReadFile(filepath.Join(src, "routes.rs")) //nolint:gosec // a source file of this repository
	if err != nil {
		return nil, err
	}
	_, table, ok := strings.Cut(string(b), "\nroutes! {\n")
	table, _, closed := strings.Cut(table, "\n}\n")
	if !ok || !closed {
		return nil, errors.New("routes.rs: the route table was not found")
	}
	rows := routeRow.FindAllStringSubmatch(table, -1)
	if len(rows) == 0 || len(rows) != strings.Count(table, "route: ") {
		return nil, fmt.Errorf("routes.rs: %d rows of %d were read", len(rows), strings.Count(table, "route: "))
	}
	var out []homeOnlyRoute
	for _, r := range rows {
		name, front, pattern, method, door := r[1], r[2], r[3], r[4], r[5]
		if door != "HomeOnly" {
			continue
		}
		h := homeOnlyRoute{name: name, method: method, control: front == "IDENTITY" || front == "None"}
		switch m := patternOfPath.FindStringSubmatch(pattern); {
		case m != nil:
			value, err := routePath(src, m[2])
			if err != nil {
				return nil, fmt.Errorf("routes.rs, %s: %w", name, err)
			}
			h.path = value
			if m[1] == "Prefix" {
				// What follows the prefix is the method's name, which the table does not hold.
				h.path, h.control = value+"X", false
			}
		case pattern == "Credentials":
			h.path = "/credentials/example-cache"
		case pattern == "ConsoleApi":
			h.path = "/api/x"
		case pattern == "Any":
			h.path = "/x"
		default:
			return nil, fmt.Errorf("routes.rs, %s: no path for the pattern %s", name, pattern)
		}
		out = append(out, h)
	}
	if !slices.ContainsFunc(out, func(h homeOnlyRoute) bool { return h.path == "/healthz" }) {
		return nil, errors.New("routes.rs: the liveness probe is not among the rows of home")
	}
	return out, nil
}

// routePath is the value of a pattern's argument: a string literal, or `module::NAME`, a constant of that module.
func routePath(src, arg string) (string, error) {
	if v, ok := strings.CutPrefix(arg, `"`); ok {
		return strings.TrimSuffix(v, `"`), nil
	}
	module, name, ok := strings.Cut(arg, "::")
	if !ok {
		return "", fmt.Errorf("cannot read %s", arg)
	}
	b, err := os.ReadFile(filepath.Join(src, module+".rs")) //nolint:gosec // a source file of this repository
	if err != nil {
		return "", err
	}
	m := regexp.MustCompile(`const ` + regexp.QuoteMeta(name) + `: &str = "([^"]*)";`).FindSubmatch(b)
	if m == nil {
		return "", fmt.Errorf("%s.rs has no constant %s", module, name)
	}
	return string(m[1]), nil
}

// refreshOnce uses a refresh token and returns the one that replaces it.
func (s *session) refreshOnce(ctx context.Context, token, endpoint string) (string, error) {
	st, body, err := s.post(ctx, endpoint, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {cliID}})
	if err != nil {
		return "", err
	}
	var out struct {
		RefreshToken string `json:"refresh_token"`
	}
	if st != http.StatusOK || json.Unmarshal(body, &out) != nil {
		return "", fmt.Errorf("the token endpoint answered %d, want 200", st)
	}
	if out.RefreshToken == "" {
		return token, nil
	}
	return out.RefreshToken, nil
}

// unknownToken asks the token endpoint about a refresh token that nobody was given, and returns the status.
func (s *session) unknownToken(ctx context.Context) (int, error) {
	st, _, err := s.post(ctx, issuer+"/token", url.Values{"grant_type": {"refresh_token"},
		"refresh_token": {strings.Repeat("x", 43)}, "client_id": {cliID}})
	return st, err
}

func outsideSmoke() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if remote {
		return errors.New("the outside smoke runs against the local installation only")
	}
	state := filepath.Join(cfg.root, ".cache", "local")
	if _, err := os.Stat(filepath.Join(state, "outside")); err != nil {
		return errors.New("this run has no outside address; start it with `SLUIS_LOCAL_OUTSIDE=1 just local-up`")
	}
	services = append(services, connectorService)
	if err := cfg.requireHealthy(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	outsideCfg, rawCfg := *cfg, *cfg
	outsideCfg.dialHost = "127.0.0.1:" + envOr("SLUIS_LOCAL_OUTSIDE_PORT", "8444")
	rawCfg.dialHost = "127.0.0.1:" + envOr("SLUIS_LOCAL_OUTSIDE_RAW_PORT", "8445")

	fmt.Println("== 1. sluis login through the outside address (alice), and the client refreshes there")
	away, err := newSession(&outsideCfg, "alice")
	if err != nil {
		return err
	}
	defer away.close()
	if _, err := away.login(ctx); err != nil {
		return fmt.Errorf("sluis login through the outside address: %w", err)
	}
	awayToken, endpoint, err := away.refreshToken()
	if err != nil {
		return err
	}
	if awayToken, err = away.refreshOnce(ctx, awayToken, endpoint); err != nil {
		return fmt.Errorf("the refresh through the outside address: %w", err)
	}

	fmt.Println("== 2. home works at the same time")
	home, err := newSession(cfg, "alice")
	if err != nil {
		return err
	}
	defer home.close()
	if _, err := home.login(ctx); err != nil {
		return fmt.Errorf("sluis login at home: %w", err)
	}
	homeToken, _, err := home.refreshToken()
	if err != nil {
		return err
	}
	if _, err := home.refreshOnce(ctx, homeToken, endpoint); err != nil {
		return fmt.Errorf("the refresh at home: %w", err)
	}
	if _, err := away.refreshOnce(ctx, awayToken, endpoint); err != nil {
		return fmt.Errorf("the refresh outside after the sign-in at home: %w", err)
	}

	fmt.Println("== 3. a path of home is, outside, a path that does not exist")
	rows, err := homeOnlyRoutes(cfg.root)
	if err != nil {
		return err
	}
	// What a visitor may add to a request changes nothing.
	forged := http.Header{addressHeader: {"203.0.113.9"}, "X-Forwarded-For": {"127.0.0.1"}, "X-Forwarded-Host": {consoleHost}}
	for _, r := range rows {
		got, err := plain(ctx, away.hc, r.method, issuer+r.path, forged)
		if err != nil {
			return err
		}
		none, err := plain(ctx, away.hc, r.method, issuer+"/nowhere", nil)
		if err != nil {
			return err
		}
		if none.status != http.StatusNotFound || got != none {
			return fmt.Errorf("%s: %s %s outside answered %d, not as a path that does not exist (%d)", r.name, r.method, r.path, got.status, none.status)
		}
		if r.control {
			atHome, err := plain(ctx, home.hc, r.method, issuer+r.path, nil)
			if err != nil {
				return err
			}
			homeNone, err := plain(ctx, home.hc, r.method, issuer+"/nowhere", nil)
			if err != nil {
				return err
			}
			if atHome == homeNone {
				return fmt.Errorf("%s: %s %s is not served at home either, so the row proves nothing", r.name, r.method, r.path)
			}
		}
		fmt.Printf("   %-16s %-4s %s\n", r.name, r.method, r.path)
	}

	fmt.Println("== 4. the address header: the connector writes it; none, or two, is refused")
	raw := rawCfg.httpClient()
	for _, c := range []struct {
		what   string
		hc     *http.Client
		values []string
		want   int
	}{
		{"a visitor's own two values, which the connector replaces", away.hc, []string{"203.0.113.9", "not-an-address"}, http.StatusOK},
		{"one address, as sent", raw, []string{"203.0.113.7"}, http.StatusOK},
		{"no address header", raw, nil, http.StatusBadRequest},
		{"two address headers", raw, []string{"203.0.113.7", "203.0.113.8"}, http.StatusBadRequest},
	} {
		h := http.Header{}
		if c.values != nil {
			h[addressHeader] = c.values
		}
		got, err := plain(ctx, c.hc, http.MethodGet, issuer+"/jwks", h)
		if err != nil {
			return err
		}
		if got.status != c.want {
			return fmt.Errorf("%s: /jwks answered %d, want %d", c.what, got.status, c.want)
		}
		fmt.Printf("   %d  %s\n", got.status, c.what)
	}

	fmt.Println("== 5. the client's limit, used up outside, leaves home working")
	if err := outsideClientLimit(ctx, cfg, filepath.Join(state, "rate-bound.json"), away, home); err != nil {
		return err
	}

	fmt.Println("== 6. sluis node can-serve sees the outside socket, as the connector's user")
	if err := cfg.canServeOutside(ctx, outsideSocket, "ok"); err != nil {
		return err
	}
	if err := cfg.canServeOutside(ctx, outsideSocket+".absent", "fail"); err != nil {
		return err
	}
	fmt.Println("\nsmoke: the outside address passed")
	return nil
}

// outsideClientLimit lowers the limit of a client on /token, uses it up through the outside address, and asks at home.
func outsideClientLimit(ctx context.Context, cfg *config, bound string, away, home *session) (err error) {
	if err := os.WriteFile(bound, []byte(`{"default": {"token_client": {"limit": 3, "window": "3600s"}}}`), 0o600); err != nil {
		return err
	}
	defer func() {
		if e := os.Remove(bound); e != nil {
			err = errors.Join(err, e)
			return
		}
		if e := cfg.reseed(ctx); e != nil {
			err = errors.Join(err, e)
		}
	}()
	if err := cfg.reseed(ctx); err != nil {
		return err
	}
	// The new limit is in force once store@ has read the document and entry has read the limits again.
	status := 0
	// Slower than the share of one source in the calls that go on to an actor, so that a refusal here is the client's limit.
	for range 30 {
		if status, err = away.unknownToken(ctx); err != nil {
			return err
		}
		if status == http.StatusTooManyRequests {
			break
		}
		time.Sleep(1200 * time.Millisecond)
	}
	if status != http.StatusTooManyRequests {
		return fmt.Errorf("the client was not refused outside within the lowered limit, the last answer was %d", status)
	}
	if status, err = home.unknownToken(ctx); err != nil {
		return err
	}
	if status != http.StatusBadRequest {
		return fmt.Errorf("the same client at home answered %d, want 400", status)
	}
	return nil
}

var alpineImage = regexp.MustCompile(`alpine@sha256:[0-9a-f]{64}`)

// canServeOutside runs `sluis node can-serve` in a container that has the sockets of entry, as the connector's user, and
// looks at the line of the outside socket alone: the other probes need what only a node has.
func (c *config) canServeOutside(ctx context.Context, socket, want string) error {
	compose, err := os.ReadFile(filepath.Join(c.root, "deploy", "local", "compose.yaml"))
	if err != nil {
		return err
	}
	image := alpineImage.Find(compose)
	if image == nil {
		return errors.New("compose.yaml names no alpine image")
	}
	dir, err := os.MkdirTemp("", "person-passwd-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	passwd := filepath.Join(dir, "passwd")
	line := connectorUser + ":x:" + connectorID + ":" + connectorID + "::/nonexistent:/sbin/nologin\n"
	if err := os.WriteFile(passwd, []byte(line), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(passwd, 0o644); err != nil { //nolint:gosec // read by the connector's user in the container; it holds no secret
		return err
	}
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", //nolint:gosec // names of this run
		"--security-opt", "no-new-privileges:true", "--user", connectorID+":"+connectorID,
		"-v", c.project+"_run-entry:/run/sluis/entry:ro", "-v", c.cli+":/sluis-cli:ro", "-v", passwd+":/etc/passwd:ro",
		"--entrypoint", "/sluis-cli", string(image),
		"node", "can-serve", "--boundary", boundary, "--output", "json", "--outside", "--outside-socket", socket, "dev-node")
	// The command ends with a status that is not 0, because a container is no node; its report is what is read.
	out, runErr := cmd.Output()
	var report struct {
		Checks []struct {
			Name, Result string
		} `json:"checks"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		return fmt.Errorf("node can-serve printed no report: %w", errors.Join(err, runErr))
	}
	for _, check := range report.Checks {
		if check.Name == "outside" {
			if check.Result != want {
				return fmt.Errorf("node can-serve says %q of %s, want %q", check.Result, socket, want)
			}
			fmt.Printf("   %-4s %s\n", check.Result, socket)
			return nil
		}
	}
	return errors.New("node can-serve reported nothing about the outside socket")
}
