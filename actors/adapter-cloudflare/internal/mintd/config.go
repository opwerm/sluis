// Package mintd is adapter-cloudflare: it serves the credential minter contract for buckets of Cloudflare R2 (ADR 0107). It opens
// the grant that policy sealed, reads the target and its parent key, and signs a short-lived key. It calls nobody outside.
//
// The adapter keeps nothing: the parent key is read through store@ for each call and held for that call only.
package mintd

import (
	"context"
	"errors"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	"sluis.id/kits/go/store"
)

// boundsID is the id of the one MinterBounds item.
const boundsID = "default"

// maxParent bounds the value of a parent key.
const maxParent = 4096

// Config reads the targets and their parent keys from store@.
type Config struct {
	bounds  *store.Client[*configv2alpha1.MinterBounds]
	secrets *store.Client[*configv2alpha1.MinterSecret]
}

// NewConfig returns the reader of the configuration over the client of store@.
func NewConfig(c storev2alpha1connect.StoreServiceClient) (*Config, error) {
	b, err := store.New(c, "MinterBounds", func() *configv2alpha1.MinterBounds { return &configv2alpha1.MinterBounds{} })
	if err != nil {
		return nil, err
	}
	s, err := store.New(c, "MinterSecret", func() *configv2alpha1.MinterSecret { return &configv2alpha1.MinterSecret{} })
	if err != nil {
		return nil, err
	}
	return &Config{bounds: b, secrets: s}, nil
}

// targets are the targets of the installation; none when it hands out no key.
func (c *Config) targets(ctx context.Context) ([]*configv2alpha1.MintTarget, error) {
	it, err := c.bounds.Get(ctx, "", boundsID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return it.Value.GetTargets(), nil
}

// parent reads a parent key. store.ErrNotFound says that the secret source holds none.
func (c *Config) parent(ctx context.Context, id string) (parentKey, error) {
	it, err := c.secrets.Get(ctx, "", id)
	if err != nil {
		return parentKey{}, err
	}
	v := it.Value.GetSecret()
	defer clear(v)
	if len(v) > maxParent || it.Value.GetParent() != id {
		return parentKey{}, errParent
	}
	return readParent(v)
}
