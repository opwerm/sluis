package sessiond

import (
	"context"
	"errors"
	"fmt"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/store"
)

// A declared resource (ADR 0021, "Resources"; RFC 8707): a URI that a resource client declares. A sign-in that names it
// gets an access token whose aud is that client. The URI itself is matched, sealed and stored, and never copied into a
// claim (REQ-ISO-029).

// maxResourceURI is the longest URI a resource can be declared with (store@'s rule). A longer value names none, so it is
// refused before any read.
const maxResourceURI = 256

// declaredResource is a resource and the client that declares it, the aud of its tokens.
type declaredResource struct {
	client   *configv2alpha1.InstallationClient
	resource *configv2alpha1.ClientResource
}

// uri is the declared URI, "" for no resource.
func (r *declaredResource) uri() string {
	if r == nil {
		return ""
	}
	return r.resource.GetUri()
}

// clientID is the id of the resource client, "" for no resource.
func (r *declaredResource) clientID() string {
	if r == nil {
		return ""
	}
	return r.client.GetId()
}

// nameIn adds the audience of the access token to the facts of an audit record. The record names the client, never the
// URI.
func (r *declaredResource) nameIn(record map[string]any) {
	if r != nil {
		record["token"] = map[string]any{"audience": r.client.GetId()}
	}
}

// clientPage is how many clients one page of the listing carries.
const clientPage = 200

// resource finds the resource declared with exactly this URI, byte for byte. store.ErrNotFound says there is none. Only a
// client of the kind exchange is a resource client; store@'s rules declare a URI once over all clients.
func (c *Config) resource(ctx context.Context, uri string) (*declaredResource, error) {
	if uri == "" || len(uri) > maxResourceURI {
		return nil, store.ErrNotFound
	}
	token := ""
	for {
		items, next, err := c.clients.List(ctx, "", store.PageSize(clientPage), store.PageToken(token))
		if err != nil {
			return nil, fmt.Errorf("list clients: %w", err)
		}
		for _, it := range items {
			if it.Value.GetKind() != kindExchange {
				continue
			}
			for _, r := range it.Value.GetResources() {
				if r.GetUri() == uri {
					return &declaredResource{client: it.Value, resource: r}, nil
				}
			}
		}
		if token = next; token == "" {
			return nil, store.ErrNotFound
		}
	}
}

// errResourceUndeclared says the request names a resource that is not declared, or more than one.
var errResourceUndeclared = errors.New("sessiond: not one declared resource")

// askedResource is the resource of a request that starts a sign-in: none, or exactly one declared URI (REQ-CLIENT-024,
// REQ-TOKEN-021). An empty value is a value: it names nothing that is declared.
func (s *Service) askedResource(ctx context.Context, values []string) (*declaredResource, error) {
	switch len(values) {
	case 0:
		return nil, nil //nolint:nilnil // nil is "no resource"
	case 1:
		return s.resourceOf(ctx, values[0])
	}
	return nil, errResourceUndeclared
}

// resourceOf is the declaration of a URI that was asked for or recorded, errResourceUndeclared when there is none.
func (s *Service) resourceOf(ctx context.Context, uri string) (*declaredResource, error) {
	r, err := s.opts.Config.resource(ctx, uri)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, errResourceUndeclared
	case err != nil:
		return nil, unavailable("client", err)
	}
	return r, nil
}

// sameResource says whether the resource parameter of a token request fits the chain or the code that records
// `recorded` ("" for none): it is left out, or it is that one URI, once.
func sameResource(values []string, recorded string) bool {
	return len(values) == 0 || (len(values) == 1 && recorded != "" && values[0] == recorded)
}

// decideResource is the second gate of a sign-in for a resource, asked after policy allowed the person the client that
// asks (q). The person must be allowed the pair as at a token exchange: the same question about the resource client, with
// the client that asks as the requester, so that every rule policy has on that client applies, a step-up included. It is
// asked once with what the resource client requires and, when the resource requires something of its own, once more with
// that, so that both are held and neither widens the other. No grant is taken from these answers: they only allow.
func (s *Service) decideResource(ctx context.Context, q question, r *declaredResource) (verdict, error) {
	q.requester, q.client, q.verbs, q.ops = q.client, r.client, nil, nil
	v, err := s.decide(ctx, q)
	if err != nil || !v.allow || len(r.resource.GetRequires()) == 0 {
		return v, err
	}
	q.requires = r.resource.GetRequires()
	return s.decide(ctx, q)
}
