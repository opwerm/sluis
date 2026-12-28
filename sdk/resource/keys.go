package resource

// The key set of the issuer, kept as "Verifying tokens" of the sluis documentation asks of a verifier.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// maxKeep is the longest a key set is kept, whatever the issuer says.
	maxKeep = 5 * time.Minute
	// unknownWait is the shortest time between two fetches that an unknown kid causes while the set is fresh.
	unknownWait = 30 * time.Second
	// failWait is the shortest time between a fetch that failed and the next one.
	failWait = 5 * time.Second
)

// keyCache holds the public keys of the issuer. A stale set is never used.
type keyCache struct {
	issuer *issuerClient
	now    func() time.Time
	wait   time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	done   sync.WaitGroup

	mu      sync.Mutex
	closed  bool
	keys    map[string]*ecdsa.PublicKey
	expires time.Time
	unknown time.Time // when an unknown kid last caused a fetch
	failed  time.Time // when the last fetch failed; zero after one that did not
	flight  *keyFlight
}

// keyFlight is one fetch, which all callers that need it wait for.
type keyFlight struct {
	done chan struct{}
	keys map[string]*ecdsa.PublicKey // nil when the fetch failed
}

func newKeyCache(issuer *issuerClient) *keyCache {
	ctx, cancel := context.WithCancel(context.Background())
	return &keyCache{issuer: issuer, now: time.Now, wait: answerWait, ctx: ctx, cancel: cancel}
}

func (c *keyCache) close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.cancel()
	c.done.Wait()
}

// key is the public key that kid names. The reason is empty, [ReasonKey] for a kid that the issuer does not have, or
// [ReasonUnavailable] when the keys cannot be had.
func (c *keyCache) key(ctx context.Context, kid string) (*ecdsa.PublicKey, Reason) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ReasonUnavailable
	}
	now := c.now()
	fresh := c.keys != nil && now.Before(c.expires)
	if fresh {
		if k, ok := c.keys[kid]; ok {
			c.mu.Unlock()
			return k, ""
		}
	}
	f := c.flight
	if f == nil {
		switch {
		case !c.failed.IsZero() && now.Sub(c.failed) < failWait:
			c.mu.Unlock()
			return nil, ReasonUnavailable
		case fresh && !c.unknown.IsZero() && now.Sub(c.unknown) < unknownWait:
			failed := !c.failed.IsZero()
			c.mu.Unlock()
			if failed {
				return nil, ReasonUnavailable
			}
			return nil, ReasonKey
		}
		if fresh {
			c.unknown = now
		}
		f = &keyFlight{done: make(chan struct{})}
		c.flight = f
		c.done.Add(1)
		go c.run(f)
	}
	c.mu.Unlock()
	select {
	case <-f.done:
	case <-ctx.Done():
		return nil, ReasonUnavailable
	}
	if f.keys == nil {
		return nil, ReasonUnavailable
	}
	if k, ok := f.keys[kid]; ok {
		return k, ""
	}
	return nil, ReasonKey
}

// run fetches the set once. It does not end because a caller went away; each request is bounded in time.
func (c *keyCache) run(f *keyFlight) {
	defer c.done.Done()
	sent := c.now()
	keys, keep, err := c.fetch(c.ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flight = nil
	if err != nil {
		c.failed = c.now()
	} else {
		c.failed = time.Time{}
		c.keys, c.expires, f.keys = keys, sent.Add(keep), keys
	}
	close(f.done)
}

// fetch reads discovery and the key set, and says how long the set may be kept.
func (c *keyCache) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, time.Duration, error) {
	d, err := c.issuer.discover(ctx, c.wait)
	if err != nil {
		return nil, 0, err
	}
	if !c.issuer.onIssuer(d.jwks) {
		return nil, 0, errors.New("jwks_uri is not on the issuer's origin")
	}
	status, header, b, err := c.issuer.do(ctx, c.wait, http.MethodGet, d.jwks, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("the key set: %w", err)
	}
	if status != http.StatusOK {
		return nil, 0, fmt.Errorf("the key set answered %d", status)
	}
	keys := keysOf(b)
	if len(keys) == 0 {
		return nil, 0, errors.New("the key set holds no key that can be used")
	}
	return keys, keepFor(header), nil
}

// keysOf reads the ES384 signing keys of a key set by their kid. Another key is passed over. A kid that stands twice
// names no key.
func keysOf(b []byte) map[string]*ecdsa.PublicKey {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(b, &set) != nil {
		return nil
	}
	out := map[string]*ecdsa.PublicKey{}
	seen := map[string]bool{}
	for _, raw := range set.Keys {
		var k jose.JSONWebKey
		if k.UnmarshalJSON(raw) != nil || k.KeyID == "" {
			continue
		}
		if seen[k.KeyID] {
			delete(out, k.KeyID)
			continue
		}
		seen[k.KeyID] = true
		pub, ok := k.Key.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P384() || (k.Use != "" && k.Use != "sig") || (k.Algorithm != "" && k.Algorithm != string(jose.ES384)) {
			continue
		}
		out[k.KeyID] = pub
	}
	return out
}

// keepFor is how long a key set may be kept: its max-age less its Age, and never longer than five minutes. Without a
// max-age it is not kept.
func keepFor(h http.Header) time.Duration {
	age := -1
	for _, line := range h.Values("Cache-Control") {
		for _, d := range strings.Split(line, ",") {
			name, value, _ := strings.Cut(strings.ToLower(strings.TrimSpace(d)), "=")
			switch name {
			case "no-store", "no-cache":
				return 0
			case "max-age":
				n, err := strconv.Atoi(value)
				if err != nil || n < 0 {
					return 0
				}
				if age < 0 || n < age {
					age = n
				}
			}
		}
	}
	if age < 0 {
		return 0
	}
	if old := h.Get("Age"); old != "" {
		n, err := strconv.Atoi(old)
		if err != nil || n < 0 {
			return 0
		}
		age = max(age-n, 0)
	}
	return time.Duration(min(age, int(maxKeep/time.Second))) * time.Second
}
