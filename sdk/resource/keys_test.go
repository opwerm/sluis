package resource

import (
	"context"
	"crypto/elliptic"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func keyServer(t *testing.T, st *stub) (*Server, *clock) {
	t.Helper()
	s, err := New(Config{Issuer: st.url(), Endpoints: endpoints(), LoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	clk := newClock()
	s.keys.now = clk.now
	return s, clk
}

func wantKey(t *testing.T, s *Server, kid string, why Reason, fetches int, st *stub) {
	t.Helper()
	k, got := s.keys.key(t.Context(), kid)
	if got != why || (k != nil) != (why == "") || st.count("/jwks") != fetches {
		t.Errorf("key %q: reason %q, %d fetches; want %q, %d", kid, got, st.count("/jwks"), why, fetches)
	}
}

// The set is kept for its max-age, and never longer than five minutes.
//
// verifies: REQ-TOKEN-060
func TestKeysAreKeptForMaxAge(t *testing.T) {
	for _, tc := range []struct {
		control, age string
		keep         time.Duration
	}{
		{"public, max-age=60", "", time.Minute},
		{"max-age=86400", "", 5 * time.Minute},
		{"public, max-age=300", "200", 100 * time.Second},
	} {
		st := newStub(t)
		st.control, st.age = tc.control, tc.age
		s, clk := keyServer(t, st)
		wantKey(t, s, "k1", "", 1, st)
		clk.add(tc.keep - time.Second)
		wantKey(t, s, "k1", "", 1, st)
		clk.add(time.Second)
		wantKey(t, s, "k1", "", 2, st)
	}
	for _, control := range []string{"", "no-store", "no-cache, max-age=300", "max-age=x", "max-age=-1", "public"} {
		t.Run("not kept: "+control, func(t *testing.T) {
			st := newStub(t)
			st.control = control
			s, _ := keyServer(t, st)
			wantKey(t, s, "k1", "", 1, st)
			wantKey(t, s, "k1", "", 2, st)
		})
	}
}

// An unknown kid fetches the set again, and not more often than the throttle lets it.
//
// verifies: REQ-TOKEN-060
func TestAnUnknownKidFetchesAgainThrottled(t *testing.T) {
	st := newStub(t)
	s, clk := keyServer(t, st)
	wantKey(t, s, "k1", "", 1, st)
	wantKey(t, s, "k2", ReasonKey, 2, st)
	wantKey(t, s, "k3", ReasonKey, 2, st)
	clk.add(unknownWait - time.Second)
	wantKey(t, s, "k2", ReasonKey, 2, st)
	clk.add(time.Second)
	// The issuer signs with a new key now, which the fetch finds.
	st.set(func() { st.kid = "k2" })
	wantKey(t, s, "k2", "", 3, st)
}

// A stale set is never used, and keys that cannot be had are unavailable, never refused.
//
// verifies: REQ-TOKEN-060
func TestNoKeysIsUnavailableAndAStaleSetIsNotUsed(t *testing.T) {
	var down atomic.Bool
	st := newStub(t)
	st.answer = func(_ string, w http.ResponseWriter, _ *http.Request) bool {
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return down.Load()
	}
	s, clk := keyServer(t, st)
	wantKey(t, s, "k1", "", 1, st)
	down.Store(true)
	// A fresh set answers for its keys while sluis is away; a kid that it does not have cannot be had.
	wantKey(t, s, "k1", "", 1, st)
	wantKey(t, s, "k2", ReasonUnavailable, 1, st)
	wantKey(t, s, "k2", ReasonUnavailable, 1, st)
	clk.add(failWait)
	wantKey(t, s, "k2", ReasonUnavailable, 1, st) // still within the throttle of unknown kids
	clk.add(5 * time.Minute)
	// The set is stale now.
	wantKey(t, s, "k1", ReasonUnavailable, 1, st)
	discoveries := st.count("/.well-known/openid-configuration")
	wantKey(t, s, "k1", ReasonUnavailable, 1, st)
	if st.count("/.well-known/openid-configuration") != discoveries {
		t.Error("a failed fetch was repeated at once")
	}
	down.Store(false)
	clk.add(failWait)
	wantKey(t, s, "k1", "", 2, st)
}

// The documents of the issuer must be its own.
//
// verifies: REQ-TOKEN-060
func TestDiscoveryMustBeTheIssuers(t *testing.T) {
	other := newStub(t)
	for name, doc := range map[string]func(u string) map[string]string{
		"another issuer": func(u string) map[string]string { return map[string]string{"issuer": u + "/", "jwks_uri": u + "/jwks"} },
		"a key set elsewhere": func(u string) map[string]string {
			return map[string]string{"issuer": u, "jwks_uri": other.url() + "/jwks"}
		},
		"no jwks_uri":         func(u string) map[string]string { return map[string]string{"issuer": u} },
		"a relative jwks_uri": func(u string) map[string]string { return map[string]string{"issuer": u, "jwks_uri": "/jwks"} },
		"user info in jwks_uri": func(u string) map[string]string {
			return map[string]string{"issuer": u, "jwks_uri": "http://a@" + u[7:] + "/jwks"}
		},
	} {
		st := newStub(t)
		st.answer = func(p string, w http.ResponseWriter, _ *http.Request) bool {
			if p == "/jwks" {
				return false
			}
			writeJSON(w, doc(st.url()))
			return true
		}
		s, _ := keyServer(t, st)
		if _, why := s.keys.key(t.Context(), "k1"); why != ReasonUnavailable {
			t.Errorf("%s: %q", name, why)
		}
	}
	if other.count("/jwks") != 0 {
		t.Error("the key set of another origin was asked for")
	}
}

// Only a P-384 signing key with a kid of its own is a key.
//
// verifies: REQ-TOKEN-060
func TestKeysThatAreNotUsed(t *testing.T) {
	good := ecKey(t, elliptic.P384())
	jwk := func(k jose.JSONWebKey) string { return marshal(t, k) }
	set := `{"keys":[{"kty":"nothing","kid":"x"},` +
		jwk(jose.JSONWebKey{Key: &good.PublicKey, KeyID: "good"}) + `,` +
		jwk(jose.JSONWebKey{Key: &good.PublicKey, KeyID: "enc", Use: "enc"}) + `,` +
		jwk(jose.JSONWebKey{Key: &good.PublicKey, KeyID: "alg", Algorithm: "ES256"}) + `,` +
		jwk(jose.JSONWebKey{Key: &ecKey(t, elliptic.P256()).PublicKey, KeyID: "p256"}) + `,` +
		jwk(jose.JSONWebKey{Key: good, KeyID: "private"}) + `,` +
		jwk(jose.JSONWebKey{Key: &good.PublicKey}) + `,` +
		jwk(jose.JSONWebKey{Key: &good.PublicKey, KeyID: "twice"}) + `,` +
		jwk(jose.JSONWebKey{Key: &good.PublicKey, KeyID: "twice"}) + `]}`
	got := keysOf([]byte(set))
	if len(got) != 1 || got["good"] == nil {
		t.Errorf("the keys are %v", got)
	}
}

// waited is a context that says when its Done channel is first asked for, which the cache does when a caller starts to
// wait for a fetch.
type waited struct {
	context.Context
	once sync.Once
	at   *sync.WaitGroup
}

func (w *waited) Done() <-chan struct{} {
	w.once.Do(w.at.Done)
	return w.Context.Done()
}

// Many callers make one fetch, which goes on when the first of them goes away.
//
// verifies: REQ-TOKEN-060
func TestManyCallersMakeOneFetch(t *testing.T) {
	release := make(chan struct{})
	st := newStub(t)
	st.answer = func(p string, _ http.ResponseWriter, _ *http.Request) bool {
		if p == "/jwks" {
			<-release
		}
		return false
	}
	s, _ := keyServer(t, st)

	gone, leave := context.WithCancel(t.Context())
	var waiting, done sync.WaitGroup
	waiting.Add(1)
	first := make(chan Reason)
	go func() {
		_, why := s.keys.key(&waited{Context: gone, at: &waiting}, "k1")
		first <- why
	}()
	waiting.Wait()
	leave()
	if why := <-first; why != ReasonUnavailable {
		t.Errorf("the caller that left: %q", why)
	}

	const n = 20
	waiting.Add(n)
	for range n {
		done.Add(1)
		go func() {
			defer done.Done()
			if _, why := s.keys.key(&waited{Context: t.Context(), at: &waiting}, "k1"); why != "" {
				t.Errorf("a caller got %q", why)
			}
		}()
	}
	waiting.Wait()
	close(release)
	done.Wait()
	if st.count("/jwks") != 1 {
		t.Errorf("%d fetches", st.count("/jwks"))
	}
}
