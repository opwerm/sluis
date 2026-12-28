package resource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Endpoint is one resource of a server: what an agent asks a token for.
type Endpoint struct {
	// Resource is the declared URI of the resource: absolute https, at most 256 bytes, with no query, fragment, user
	// information or percent-encoding.
	Resource string
	// ClientID is the resource client that the resource is declared on: the aud of every token of this endpoint. No two
	// endpoints of a server share one.
	ClientID string
	// Name is the name of the resource in its metadata.
	Name string
	// Scopes are the scopes that the metadata advertises.
	Scopes []string
	// Required are the scopes that the token of every request needs. Each is one of Scopes.
	Required []string
	// AllowPerson takes a token without act as well: a person's own token, or a workload's. Such a token has no scope,
	// so Required is not asked of it. Without it, only the token of an agent session is taken.
	AllowPerson bool
	// Fronts are the client ids of the servers in front of this one. Empty means that an agent's token comes straight
	// from the agent (client_id is act.sub). Otherwise it comes from one of these (client_id is in the list and is not
	// act.sub) and from nobody else; AllowPerson is then refused.
	Fronts []string
}

// Refusal is what the hook of a [Server] is told of a request that was not let through.
type Refusal struct {
	// Endpoint is the client id of the endpoint.
	Endpoint string
	Reason   Reason
}

// Config is the configuration of a [Server].
type Config struct {
	// Issuer is the issuer URL of sluis, exactly as the tokens name it. It uses https.
	Issuer string
	// Endpoints are the resources that the server serves, at least one.
	Endpoints []Endpoint
	// HTTPClient makes the requests to the issuer, for instance with a CA of its own. Nil is a client of the package's
	// own. Redirects are not followed, whatever the client says.
	HTTPClient *http.Client
	// Refused, when set, is told of every request that is not let through. It must not block.
	Refused func(context.Context, Refusal)
	// LoopbackHTTP allows an issuer with http on 127.0.0.1 or [::1]. It is for tests.
	LoopbackHTTP bool
}

// Server checks the callers of a resource server.
type Server struct {
	issuer    *issuerClient
	keys      *keyCache
	refused   func(context.Context, Refusal)
	endpoints map[string]*Endpoint // by client id
}

const (
	wellKnown   = "/.well-known/oauth-protected-resource"
	maxResource = 256
	maxDisplay  = 128
	// retryAfter is the Retry-After of a 503, in seconds.
	retryAfter = 5
)

// New checks the configuration. It asks the issuer nothing: the keys are fetched at the first request.
func New(cfg Config) (*Server, error) {
	issuer, err := newIssuerClient(cfg.Issuer, cfg.HTTPClient, cfg.LoopbackHTTP)
	if err != nil {
		return nil, err
	}
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("resource: Endpoints is empty")
	}
	s := &Server{issuer: issuer, refused: cfg.Refused, endpoints: map[string]*Endpoint{}}
	// Two endpoints of one URI have one metadata path too, so the paths hold both.
	paths := map[string]bool{}
	for i, e := range cfg.Endpoints {
		if err := e.check(); err != nil {
			return nil, fmt.Errorf("resource: Endpoints[%d].%w", i, err)
		}
		_, p := e.metadata()
		switch {
		case s.endpoints[e.ClientID] != nil:
			return nil, fmt.Errorf("resource: Endpoints[%d].ClientID is another endpoint's: the two would take each other's tokens", i)
		case paths[p]:
			return nil, fmt.Errorf("resource: Endpoints[%d].Resource is another endpoint's, or has its metadata path", i)
		}
		paths[p] = true
		e.Scopes, e.Required, e.Fronts = slices.Clone(e.Scopes), slices.Clone(e.Required), slices.Clone(e.Fronts)
		s.endpoints[e.ClientID] = &e
	}
	s.keys = newKeyCache(issuer)
	return s, nil
}

// check says which field of an endpoint does not hold.
func (e *Endpoint) check() error {
	// A sentence here starts with the name of the field, which [New] puts behind "Endpoints[i].".
	if len(e.Resource) > maxResource {
		return fmt.Errorf("Resource is longer than %d bytes", maxResource) //nolint:staticcheck // a field name
	}
	u, err := checkURL("Resource", e.Resource, false)
	if err != nil {
		return errors.New(strings.TrimPrefix(err.Error(), "resource: "))
	}
	if strings.Contains(e.Resource, "%") || u.Path != "" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") && u.Path != "/" {
		return errors.New("Resource has a path with percent-encoding, a dot segment or an empty segment") //nolint:staticcheck // a field name
	}
	if !clientID(e.ClientID) {
		return errors.New("ClientID is empty or holds a space or a control character")
	}
	if e.Name == "" || len(e.Name) > maxDisplay || strings.ContainsFunc(e.Name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errors.New("Name is empty, too long or holds a control character") //nolint:staticcheck // a field name
	}
	if !scopeNames(e.Scopes) {
		return errors.New("Scopes holds a name that is malformed or twice, or more than 16") //nolint:staticcheck // a field name
	}
	if !scopeNames(e.Required) {
		return errors.New("Required holds a name that is malformed or twice, or more than 16") //nolint:staticcheck // a field name
	}
	for _, r := range e.Required {
		if !slices.Contains(e.Scopes, r) {
			return errors.New("Required names a scope that Scopes does not") //nolint:staticcheck // a field name
		}
	}
	for i, f := range e.Fronts {
		if !clientID(f) || f == e.ClientID || slices.Contains(e.Fronts[:i], f) {
			return errors.New("Fronts holds an empty id, an id twice or the endpoint's own") //nolint:staticcheck // a field name
		}
	}
	if e.AllowPerson && len(e.Fronts) > 0 {
		return errors.New("AllowPerson cannot stand beside Fronts, which takes the tokens of those servers and nothing else")
	}
	return nil
}

// clientID is a client id that can be compared: not empty, printable ASCII without a space.
func clientID(id string) bool {
	if id == "" || len(id) > maxName {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] <= ' ' || id[i] >= 0x7f {
			return false
		}
	}
	return true
}

// metadata is the URL of the metadata of the endpoint and its path: the well-known path inserted between the host and
// the path of the resource URI (RFC 9728 section 3.1).
func (e *Endpoint) metadata() (address, p string) {
	// The scheme and the host are what stands before the first slash after "//".
	rest := e.Resource[strings.Index(e.Resource, "//")+2:]
	host, tail, found := strings.Cut(rest, "/")
	p = wellKnown
	if found && tail != "" {
		p += "/" + tail
	}
	return e.Resource[:len(e.Resource)-len(rest)] + host + p, p
}

func (s *Server) endpoint(id string) (*Endpoint, error) {
	e := s.endpoints[id]
	if e == nil {
		return nil, fmt.Errorf("resource: no endpoint has the client id %q", id)
	}
	return e, nil
}

// Format prints the server as its issuer, whatever the verb: a printed form of the package's types shows no token.
func (s *Server) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "resource.Server(%s)", s.issuer.issuer)
}

// Close ends what the server started. A request after it is answered as when sluis does not answer.
func (s *Server) Close() {
	s.keys.close()
	s.issuer.close()
}

// Protect lets through to next only a request whose one Authorization header carries a bearer token that the endpoint of
// this client id takes. The request that next gets has the caller in its context ([CallerFrom]) and no Authorization
// header. Every other request is answered here, with a body that says nothing about why:
//
//   - 401 with WWW-Authenticate, which names the metadata, and error="invalid_token" when a token was sent;
//   - 403 with error="insufficient_scope" and the required scopes;
//   - 503 with Retry-After when the keys of the issuer cannot be had.
func (s *Server) Protect(id string, next http.Handler) (http.Handler, error) {
	e, err := s.endpoint(id)
	if err != nil {
		return nil, err
	}
	if next == nil {
		return nil, errors.New("resource: the handler is nil")
	}
	address, _ := e.metadata()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, reason := bearer(r.Header.Values("Authorization"))
		var c Caller
		if reason == "" {
			c, reason = s.verify(r.Context(), e, token)
		}
		if reason != "" {
			s.answer(w, r, e, address, reason)
			return
		}
		p := &principal{caller: c, audience: e.ClientID, token: func() string { return token }}
		r = r.Clone(context.WithValue(r.Context(), callerKey{}, p))
		r.Header.Del("Authorization")
		next.ServeHTTP(w, r)
	}), nil
}

// answer refuses a request.
func (s *Server) answer(w http.ResponseWriter, r *http.Request, e *Endpoint, address string, reason Reason) {
	if s.refused != nil {
		s.refused(r.Context(), Refusal{Endpoint: e.ClientID, Reason: reason})
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	meta := `resource_metadata="` + address + `"`
	var status int
	switch reason {
	case ReasonUnavailable:
		status = http.StatusServiceUnavailable
		h.Set("Retry-After", strconv.Itoa(retryAfter))
	case ReasonScope:
		status = http.StatusForbidden
		h.Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+strings.Join(e.Required, " ")+`", `+meta)
	case ReasonNoToken:
		status = http.StatusUnauthorized
		h.Set("WWW-Authenticate", "Bearer "+meta)
	default:
		status = http.StatusUnauthorized
		h.Set("WWW-Authenticate", `Bearer error="invalid_token", `+meta)
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, http.StatusText(status)+"\n")
}

// Metadata is the protected resource metadata of the endpoint of this client id (RFC 9728) and the path to serve it at.
// It needs no sign-in and answers GET and HEAD.
func (s *Server) Metadata(id string) (string, http.Handler, error) {
	e, err := s.endpoint(id)
	if err != nil {
		return "", nil, err
	}
	doc, err := json.Marshal(struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
		Scopes   []string `json:"scopes_supported,omitempty"`
		Methods  []string `json:"bearer_methods_supported"`
		Name     string   `json:"resource_name"`
	}{e.Resource, []string{s.issuer.issuer}, e.Scopes, []string{"header"}, e.Name})
	if err != nil {
		return "", nil, err
	}
	_, p := e.metadata()
	return p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A pattern that ends in a slash matches a subtree, and this document is one path only.
		if r.URL.Path != p {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(doc)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(doc)
		}
	}), nil
}
