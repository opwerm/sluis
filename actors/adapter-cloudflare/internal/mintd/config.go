// Package mintd is adapter-cloudflare: it serves the credential minter contract for buckets of Cloudflare R2 (ADR 0107). It opens
// the grant that policy sealed, reads the target and its parent key, and signs a short-lived key. It calls nobody outside.
//
// The adapter keeps nothing: the parent key is read through store@ for each call and held for that call only.
package mintd

import (
	"context"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	"sluis.id/kits/go/store"
)

// maxParent bounds the value of a parent key.
const maxParent = 4096

// Config reads the targets and their parent keys from store@.
type Config struct {
	targets *store.Client[*configv2alpha1.InstallationMinterTarget]
	secrets *store.Client[*configv2alpha1.MinterSecret]
}

// NewConfig returns the reader of the configuration over the client of store@.
func NewConfig(c storev2alpha1connect.StoreServiceClient) (*Config, error) {
	t, err := store.New(c, "InstallationMinterTarget", func() *configv2alpha1.InstallationMinterTarget {
		return &configv2alpha1.InstallationMinterTarget{}
	})
	if err != nil {
		return nil, err
	}
	s, err := store.New(c, "MinterSecret", func() *configv2alpha1.MinterSecret { return &configv2alpha1.MinterSecret{} })
	if err != nil {
		return nil, err
	}
	return &Config{targets: t, secrets: s}, nil
}

// target reads one target by its name; store.ErrNotFound says that the installation has none of this name. Whether it is within
// the limits of MinterBounds, store@ has checked over the whole set that it serves (ADR 0113).
func (c *Config) target(ctx context.Context, name string) (*configv2alpha1.InstallationMinterTarget, error) {
	it, err := c.targets.Get(ctx, "", name)
	if err != nil {
		return nil, err
	}
	return it.Value, nil
}

// readable asks for the targets, to say whether store@ serves them.
func (c *Config) readable(ctx context.Context) error {
	_, _, err := c.targets.List(ctx, "", store.PageSize(1))
	return err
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
