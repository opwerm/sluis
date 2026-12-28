package resource

// The exchange of a server in front (ADR 0097; "The exchange of a server in front" of the contracts).

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
)

const (
	grantExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	accessToken   = "urn:ietf:params:oauth:token-type:access_token" //nolint:gosec // the name of a token type, not a token
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	// assertionLife is how long an assertion lives. sluis takes at most 60 seconds.
	assertionLife = 50 * time.Second
	// maxExchanged is the longest a token of an exchange may live.
	maxExchanged = 300 * time.Second
	// renewBefore is how long before its end a kept token is renewed; half its life when that is shorter.
	renewBefore = 30 * time.Second
	// keepRefusal is how long a refusal is answered again without asking.
	keepRefusal = 5 * time.Second
	// retryWait is the shortest time between a renewal that sluis did not answer and the next one.
	retryWait = 2 * time.Second
	// cacheSize is the most answers kept, unless the configuration says otherwise.
	cacheSize = 1024
)

// RefusedError says that no token is given for this caller and this server behind. Trying again does not help until
// something changes.
type RefusedError struct {
	// Code is the OAuth error code, such as "invalid_target". It is sluis's, or the one that sluis would give where
	// the package refuses by itself and sends nothing.
	Code string
}

func (e *RefusedError) Error() string { return "resource: the exchange was refused: " + e.Code }

// UnavailableError says that there is no answer now: sluis did not answer, answered 5xx or 429, or answered something
// that is no answer. The same call may work later.
type UnavailableError struct{ cause error }

func (e *UnavailableError) Error() string {
	return "resource: the exchange is unavailable: " + e.cause.Error()
}

// Unwrap is what failed.
func (e *UnavailableError) Unwrap() error { return e.cause }

func unavailable(format string, args ...any) error {
	return &UnavailableError{cause: fmt.Errorf(format, args...)}
}

// ExchangerConfig is the configuration of an [Exchanger].
type ExchangerConfig struct {
	// Issuer is the issuer URL of sluis. It uses https.
	Issuer string
	// ClientID is the resource client of the server in front: the one whose tokens it exchanges.
	ClientID string
	// Key signs the client assertions: ECDSA P-256 or P-384 (see [ReadKey]). Its public half is declared in the
	// client's keys.
	Key crypto.Signer
	// KeyID is the kid of the declared key.
	KeyID string
	// HTTPClient makes the requests to the issuer. Nil is a client of the package's own. Redirects are not followed.
	HTTPClient *http.Client
	// LoopbackHTTP allows an issuer, and an origin behind, with http on 127.0.0.1 or [::1]. It is for tests.
	LoopbackHTTP bool
	// CacheSize is the most tokens kept at once. Zero is 1024.
	CacheSize int
}

// Exchanger exchanges a caller's token for a token for a server behind, as one server in front.
type Exchanger struct {
	issuer   *issuerClient
	clientID string
	signer   jose.Signer
	size     int
	now      func() time.Time
	wait     time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	done   sync.WaitGroup
	own    *http.Transport // of the transports to the servers behind that were given no base

	mu       sync.Mutex
	closed   bool
	cache    map[exchangeKey]*kept
	flights  map[exchangeKey]*flight
	endpoint string
	until    time.Time // how long endpoint is kept
}

type exchangeKey struct {
	subject          [sha256.Size]byte
	audience, scopes string
}

// kept is one answer. A token is held in a function, so that no printed form of the exchanger shows it.
type kept struct {
	token   func() string
	expires time.Time
	renew   time.Time
	retry   time.Time // no new renewal before this
	refusal *RefusedError
}

// flight is one exchange in progress, which all calls for the same key wait for.
type flight struct {
	done    chan struct{}
	token   func() string
	expires time.Time
	err     error
}

// NewExchanger checks the configuration. It asks the issuer nothing.
func NewExchanger(cfg ExchangerConfig) (*Exchanger, error) {
	issuer, err := newIssuerClient(cfg.Issuer, cfg.HTTPClient, cfg.LoopbackHTTP)
	if err != nil {
		return nil, err
	}
	switch {
	case !clientID(cfg.ClientID):
		return nil, errors.New("resource: ClientID is empty or holds a space or a control character")
	case cfg.Key == nil:
		return nil, errors.New("resource: Key is nil")
	case cfg.KeyID == "" || len(cfg.KeyID) > maxName:
		return nil, errors.New("resource: KeyID is empty or too long")
	case cfg.CacheSize < 0:
		return nil, errors.New("resource: CacheSize is negative")
	}
	pub, ok := cfg.Key.Public().(*ecdsa.PublicKey)
	var alg jose.SignatureAlgorithm
	switch {
	case ok && pub.Curve == elliptic.P256():
		alg = jose.ES256
	case ok && pub.Curve == elliptic.P384():
		alg = jose.ES384
	default:
		return nil, errors.New("resource: Key is not an ECDSA key of P-256 or P-384")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: cryptosigner.Opaque(cfg.Key)},
		(&jose.SignerOptions{}).WithHeader("kid", cfg.KeyID))
	if err != nil {
		return nil, errors.New("resource: Key cannot sign")
	}
	ctx, cancel := context.WithCancel(context.Background())
	size := cfg.CacheSize
	if size == 0 {
		size = cacheSize
	}
	return &Exchanger{
		issuer: issuer, clientID: cfg.ClientID, signer: signer, size: size, now: time.Now, wait: answerWait,
		ctx: ctx, cancel: cancel, own: newTransport(),
		cache: map[exchangeKey]*kept{}, flights: map[exchangeKey]*flight{},
	}, nil
}

// Format prints the exchanger as its client, whatever the verb: a printed form shows no token and no key.
func (x *Exchanger) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "resource.Exchanger(%s)", x.clientID)
}

// Close ends the exchanges in progress and forgets every token. Every call after it is unavailable.
func (x *Exchanger) Close() {
	x.mu.Lock()
	x.closed = true
	x.cache = map[exchangeKey]*kept{}
	x.mu.Unlock()
	x.cancel()
	x.done.Wait()
	x.issuer.close()
	x.own.CloseIdleConnections()
}

// Source gives the tokens for one server behind.
type Source struct {
	x        *Exchanger
	audience string
	scopes   []string // sorted; empty is every scope of the caller that the server behind declares
}

// Source gives the tokens for the server behind whose resource client is audience. With scopes, the new token has at
// most these.
func (x *Exchanger) Source(audience string, scopes ...string) (*Source, error) {
	if !clientID(audience) || audience == x.clientID {
		return nil, errors.New("resource: the audience is empty, malformed or the server in front itself")
	}
	if !scopeNames(scopes) {
		return nil, errors.New("resource: a scope is malformed or twice, or there are more than 16")
	}
	scopes = slices.Clone(scopes)
	slices.Sort(scopes)
	return &Source{x: x, audience: audience, scopes: scopes}, nil
}

// Format prints the source as its audience, whatever the verb.
func (s *Source) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "resource.Source(%s)", s.audience)
}

// Token is a token for the server behind, for the caller of this context. It returns [ErrNoCaller] without a caller, a
// [RefusedError] or an [UnavailableError]. It never gives another identity in the caller's place, and a server must not
// fall back to its own when this fails.
func (s *Source) Token(ctx context.Context) (string, error) {
	x := s.x
	p, ok := principalOf(ctx)
	if !ok {
		return "", ErrNoCaller
	}
	c := p.caller
	// What sluis refuses whatever it is asked is refused here, and nothing is sent.
	switch {
	case p.audience != x.clientID:
		return "", &RefusedError{Code: "invalid_request"}
	case c.Agent == "":
		return "", &RefusedError{Code: "unauthorized_client"}
	case c.Client != c.Agent || !x.now().Before(c.Expires):
		return "", &RefusedError{Code: "invalid_request"}
	}
	for _, want := range s.scopes {
		if !slices.Contains(c.Scopes, want) {
			return "", &RefusedError{Code: "invalid_scope"}
		}
	}
	subject := p.token()
	key := exchangeKey{subject: sha256.Sum256([]byte(subject)), audience: s.audience, scopes: strings.Join(s.scopes, " ")}

	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		return "", unavailable("the exchanger is closed")
	}
	now := x.now()
	if k := x.cache[key]; k != nil {
		if k.refusal != nil {
			if now.Before(k.expires) {
				x.mu.Unlock()
				return "", k.refusal
			}
			delete(x.cache, key)
		} else if !now.Before(k.expires) {
			delete(x.cache, key)
		} else if now.Before(k.renew) || now.Before(k.retry) {
			x.mu.Unlock()
			return k.token(), nil
		}
	}
	f := x.flights[key]
	if f == nil {
		f = &flight{done: make(chan struct{})}
		x.flights[key] = f
		x.done.Add(1)
		allowed := s.scopes
		if len(allowed) == 0 {
			allowed = slices.Clone(c.Scopes)
		}
		go x.run(f, key, func() string { return subject }, allowed, c.Expires)
	}
	x.mu.Unlock()

	select {
	case <-f.done:
	case <-ctx.Done():
		return "", &UnavailableError{cause: ctx.Err()}
	}
	if f.err != nil {
		return "", f.err
	}
	if !x.now().Before(f.expires) {
		return "", unavailable("the token has ended")
	}
	return f.token(), nil
}

// run makes one exchange and keeps its answer. It does not end because a caller went away; it is bounded in time.
func (x *Exchanger) run(f *flight, key exchangeKey, subject func() string, allowed []string, subjectEnd time.Time) {
	defer x.done.Done()
	ctx, cancel := context.WithTimeout(x.ctx, x.wait)
	defer cancel()
	sent := x.now()
	token, life, err := x.exchange(ctx, subject(), key.audience, key.scopes, allowed)

	x.mu.Lock()
	defer x.mu.Unlock()
	defer close(f.done)
	delete(x.flights, key)
	now := x.now()
	var refused *RefusedError
	switch {
	case err == nil:
		expires := sent.Add(life)
		if subjectEnd.Before(expires) {
			expires = subjectEnd
		}
		f.token, f.expires = func() string { return token }, expires
		if now.Before(expires) {
			x.keep(key, &kept{token: f.token, expires: expires, renew: expires.Add(-min(renewBefore, expires.Sub(sent)/2))})
		}
	case errors.As(err, &refused):
		// A refusal takes the place of a token that was kept.
		f.err = refused
		x.keep(key, &kept{refusal: refused, expires: now.Add(keepRefusal)})
	default:
		if k := x.cache[key]; k != nil && k.refusal == nil && now.Before(k.expires) {
			k.retry = now.Add(retryWait)
			f.token, f.expires = k.token, k.expires
			return
		}
		f.err = err
	}
}

// keep stores an answer, within the bound: the ended ones go first, then the one that ends soonest. The lock is held.
func (x *Exchanger) keep(key exchangeKey, k *kept) {
	if x.closed {
		return
	}
	if _, has := x.cache[key]; !has && len(x.cache) >= x.size {
		now := x.now()
		for other, v := range x.cache {
			if !now.Before(v.expires) {
				delete(x.cache, other)
			}
		}
		for len(x.cache) >= x.size {
			var soonest exchangeKey
			var at time.Time
			for other, v := range x.cache {
				if at.IsZero() || v.expires.Before(at) {
					soonest, at = other, v.expires
				}
			}
			delete(x.cache, soonest)
		}
	}
	x.cache[key] = k
}

// tokenEndpoint is the token endpoint of discovery, kept for five minutes at most.
func (x *Exchanger) tokenEndpoint(ctx context.Context) (string, error) {
	x.mu.Lock()
	endpoint, until := x.endpoint, x.until
	x.mu.Unlock()
	if endpoint != "" && x.now().Before(until) {
		return endpoint, nil
	}
	sent := x.now()
	d, err := x.issuer.discover(ctx, x.wait)
	if err != nil {
		return "", err
	}
	if !x.issuer.onIssuer(d.token) {
		return "", errors.New("token_endpoint is not on the issuer's origin")
	}
	x.mu.Lock()
	x.endpoint, x.until = d.token, sent.Add(maxKeep)
	x.mu.Unlock()
	return d.token, nil
}

// assertion is a new client assertion (RFC 7523 section 2.2), with a jti of its own.
func (x *Exchanger) assertion() (string, error) {
	var jti [16]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return "", err
	}
	now := x.now()
	claims, err := json.Marshal(map[string]any{
		"iss": x.clientID, "sub": x.clientID, "aud": x.issuer.issuer,
		"iat": now.Unix(), "exp": now.Add(assertionLife).Unix(), "jti": base64.RawURLEncoding.EncodeToString(jti[:]),
	})
	if err != nil {
		return "", err
	}
	jws, err := x.signer.Sign(claims)
	if err != nil {
		return "", errors.New("the client assertion could not be signed")
	}
	return jws.CompactSerialize()
}

// exchange asks sluis once.
func (x *Exchanger) exchange(ctx context.Context, subject, audience, scope string, allowed []string) (string, time.Duration, error) {
	endpoint, err := x.tokenEndpoint(ctx)
	if err != nil {
		return "", 0, unavailable("%w", err)
	}
	assertion, err := x.assertion()
	if err != nil {
		return "", 0, unavailable("%w", err)
	}
	form := url.Values{
		"grant_type":            {grantExchange},
		"subject_token":         {subject},
		"subject_token_type":    {accessToken},
		"audience":              {audience},
		"client_assertion_type": {assertionType},
		"client_assertion":      {assertion},
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	status, _, body, err := x.issuer.do(ctx, x.wait, http.MethodPost, endpoint, form)
	if err != nil {
		return "", 0, unavailable("%w", err)
	}
	m, isObject := object(body)
	switch status {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		code, _ := text(m, "error")
		if !errorCode(code) || code == "server_error" || code == "temporarily_unavailable" {
			return "", 0, unavailable("the token endpoint answered %d with no OAuth refusal", status)
		}
		return "", 0, &RefusedError{Code: code}
	default:
		return "", 0, unavailable("the token endpoint answered %d", status)
	}

	// The signature of the new token is the business of the server behind.
	wrong := func(what string) (string, time.Duration, error) {
		return "", 0, unavailable("the answer of the token endpoint has a wrong %s", what)
	}
	if !isObject {
		return wrong("body")
	}
	token, _ := text(m, "access_token")
	if len(token) > maxToken || !token68(token) {
		return wrong("access_token")
	}
	if t, _ := text(m, "token_type"); !strings.EqualFold(t, "Bearer") {
		return wrong("token_type")
	}
	if t, _ := text(m, "issued_token_type"); t != accessToken {
		return wrong("issued_token_type")
	}
	life, ok := number(m, "expires_in")
	if !ok || life <= 0 || life > int64(maxExchanged/time.Second) {
		return wrong("expires_in")
	}
	granted, _ := text(m, "scope")
	names, ok := scopesOf(granted)
	if !ok {
		return wrong("scope")
	}
	for _, n := range names {
		if !slices.Contains(allowed, n) {
			return wrong("scope")
		}
	}
	return token, time.Duration(life) * time.Second, nil
}

// errorCode is an OAuth error code that can be shown: lower-case letters and "_".
func errorCode(code string) bool {
	return code != "" && len(code) <= maxScope && strings.Trim(code, "abcdefghijklmnopqrstuvwxyz_") == ""
}
