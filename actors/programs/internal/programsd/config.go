package programsd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"google.golang.org/protobuf/proto"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	"sluis.id/kits/go/k8stoken"
	"sluis.id/kits/go/store"
)

const (
	// developmentEnvironment is the Boundary.environment of a boundary that holds no real key.
	developmentEnvironment = "development"

	// singleton is the id of a singleton config kind.
	singleton = "default"

	// trustTTL is how long the clusters are kept in memory. They are asked for before the caller is known, so a flood of
	// calls must not become a flood of reads. A key that is taken out of the configuration stops within this time.
	trustTTL = 5 * time.Second
	// trustRetry is how long a failed read of them is kept.
	trustRetry = time.Second
	// trustRead bounds one read of them. The listener gives no deadline to an authenticator.
	trustRead = 2 * time.Second

	// maxPages bounds the pages of a kind that are read: a kind of more is a fault.
	maxPages = 64
)

// Config reads the configuration of programs from store@: ProgramTrust, ProgramKeys and the Boundary.
type Config struct {
	boundary *store.Client[*configv2alpha1.Boundary]
	trust    *store.Client[*configv2alpha1.ProgramTrust]
	programs *store.Client[*configv2alpha1.ProgramKeys]
	now      func() time.Time

	mu     sync.Mutex
	cur    *trusted
	curErr error
	curAt  time.Time

	// seen is set once the programs were read, so that "not read yet" and "cannot be read now" have different words.
	seen atomic.Bool
}

// NewConfig returns the reader over the client of store@. now is the clock; nil means time.Now.
func NewConfig(c storev2alpha1connect.StoreServiceClient, now func() time.Time) (*Config, error) {
	if now == nil {
		now = time.Now
	}
	out := Config{now: now}
	var err error
	if out.boundary, err = store.New(c, "Boundary", func() *configv2alpha1.Boundary { return &configv2alpha1.Boundary{} }); err != nil {
		return nil, err
	}
	if out.trust, err = store.New(c, "ProgramTrust", func() *configv2alpha1.ProgramTrust { return &configv2alpha1.ProgramTrust{} }); err != nil {
		return nil, err
	}
	if out.programs, err = store.New(c, "ProgramKeys", func() *configv2alpha1.ProgramKeys { return &configv2alpha1.ProgramKeys{} }); err != nil {
		return nil, err
	}
	return &out, nil
}

// trusted is who may show a token: the one audience, and the clusters by their issuer.
type trusted struct {
	domain   string // the trust domain of the boundary, the first part of the name of every workload
	audience string
	clusters map[string]*cluster
}

// cluster is one trust entry.
type cluster struct {
	name     string
	declared []*configv2alpha1.TrustedKey
	keys     *jose.JSONWebKeySet
}

// trusted is who may show a token now. An error means that nobody can be known, which is not that nobody may ask.
func (c *Config) trusted(ctx context.Context) (*trusted, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	keep := trustTTL
	if c.curErr != nil {
		keep = trustRetry
	}
	if now := c.now(); c.curAt.IsZero() || now.Sub(c.curAt) >= keep || now.Before(c.curAt) {
		// Not the caller's context: a caller that goes away would leave its error to the others.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), trustRead)
		defer cancel()
		c.cur, c.curErr = c.readTrust(ctx)
		c.curAt = now
	}
	return c.cur, c.curErr
}

func (c *Config) readTrust(ctx context.Context) (*trusted, error) {
	b, err := c.Boundary(ctx)
	if err != nil {
		return nil, err
	}
	// The boundary may have changed since the start (Run).
	if err := mayListen(b); err != nil {
		return nil, err
	}
	if b.GetTrustDomain() == "" {
		return nil, errors.New("the Boundary has no trust domain")
	}
	// A list, because store@ records a read of an item that is not there as a refusal.
	docs, err := all(ctx, c.trust)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(docs, func(d store.Item[*configv2alpha1.ProgramTrust]) bool { return d.ID == singleton })
	if i < 0 {
		return nil, errors.New("there is no ProgramTrust")
	}
	doc := docs[i].Value
	if doc.GetAudience() == "" || len(doc.GetIssuers()) == 0 {
		return nil, errors.New("the ProgramTrust has no audience or no issuer")
	}
	out := &trusted{domain: b.GetTrustDomain(), audience: doc.GetAudience(), clusters: map[string]*cluster{}}
	for _, ti := range doc.GetIssuers() {
		set, err := k8stoken.DeclaredKeys(ti.GetKeys())
		if err != nil || ti.GetIssuer() == "" || ti.GetCluster() == "" || out.clusters[ti.GetIssuer()] != nil {
			// The loader refuses such an entry. One that came through all the same trusts nobody.
			return nil, fmt.Errorf("the ProgramTrust has an entry that cannot be used: %q", ti.GetCluster())
		}
		out.clusters[ti.GetIssuer()] = &cluster{name: ti.GetCluster(), declared: ti.GetKeys(), keys: set}
	}
	return out, nil
}

// Boundary reads the boundary's document.
func (c *Config) Boundary(ctx context.Context) (*configv2alpha1.Boundary, error) {
	it, err := c.boundary.Get(ctx, "", singleton)
	if err != nil {
		return nil, err
	}
	return it.Value, nil
}

// Listed says whether the documents give an identity the right to do an operation with each of the keys. It reads them for
// every call: a right that was taken back ends with the read, also while policy still has the older rules.
func (c *Config) Listed(ctx context.Context, who identity, op operation, keys []string) (bool, error) {
	docs, err := c.identities(ctx)
	if err != nil {
		return false, err
	}
	for _, k := range keys {
		program, key, ok := splitScope(k)
		if !ok || !docs.gives(program, key, who, op) {
			return false, nil
		}
	}
	return len(keys) > 0, nil
}

// Known says whether any document names an identity.
func (c *Config) Known(ctx context.Context, who identity) (bool, error) {
	docs, err := c.identities(ctx)
	if err != nil {
		return false, err
	}
	for _, d := range docs {
		if slices.ContainsFunc(d.GetIdentities(), who.is) {
			return true, nil
		}
	}
	return false, nil
}

// programs are the ProgramKeys documents by the name of the program.
type programs map[string]*configv2alpha1.ProgramKeys

func (c *Config) identities(ctx context.Context) (programs, error) {
	docs, err := all(ctx, c.programs)
	if err != nil {
		return nil, err
	}
	out := programs{}
	for _, d := range docs {
		out[d.ID] = d.Value
	}
	c.seen.Store(true)
	return out, nil
}

// unread is the word for programs that cannot be read.
func (c *Config) unread() string {
	if c.seen.Load() {
		return wordStore
	}
	return wordStarting
}

// gives says whether the document of a program lists the key, and the identity with the right to it.
func (p programs) gives(program, key string, who identity, op operation) bool {
	d := p[program]
	return slices.Contains(d.GetKeys(), key) && slices.ContainsFunc(d.GetIdentities(), func(i *configv2alpha1.ProgramIdentity) bool {
		return who.is(i) && slices.Contains(op.right(i), key)
	})
}

// all reads every item of a config kind.
func all[T proto.Message](ctx context.Context, c *store.Client[T]) ([]store.Item[T], error) {
	var out []store.Item[T]
	token := ""
	for range maxPages {
		opts := []store.ListOption{store.PageSize(200)}
		if token != "" {
			opts = append(opts, store.PageToken(token))
		}
		items, next, err := c.List(ctx, "", opts...)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
		if next == "" {
			return out, nil
		}
		token = next
	}
	return nil, errors.New("more pages than the configuration has")
}
