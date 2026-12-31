package sessiond

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// errNotOurs says an envelope did not open: a forged, altered, expired-key or foreign cookie or sealed value. key@
// gives one answer for every cause (permission_denied, reason open), so the caller cannot tell which.
var errNotOurs = errors.New("sessiond: the sealed value does not open")

// keys is session's use of key@. Every call is a Connect call on the socket key@ opens for session alone.
type keys struct {
	c keyv2alpha1connect.KeyServiceClient
}

// The labels session gives to Mac (0006 "Sign and Mac": a label separates two uses of one purpose).
const (
	labelUpstreamLink = "sluis-upstream-link-v2" // v2: the input is (issuer, value), without the claim name
	labelUpstreamPin  = "sluis-upstream-pin-v1"
	labelUserCode     = "sluis-user-code-v1"
	labelAgentGate    = "sluis-agent-session-gate-v1"
)

// mac is a keyed hash with HMAC-SHA384 at key@ over the boundary's mac key (purpose "mac", tenant ""). session has no
// other use of Mac: a person's subject is made of no key (ADR 0019, "Assigning a subject"), so there is no tenant key
// to Mac under and no grant to carry.
func (k keys) mac(ctx context.Context, label string, input []byte) ([]byte, error) {
	res, err := k.c.Mac(ctx, connect.NewRequest(&keyv2alpha1.MacRequest{Purpose: "mac", Label: label, Input: input}))
	if err != nil {
		return nil, fmt.Errorf("key mac: %w", err)
	}
	if len(res.Msg.GetMac()) < 32 {
		return nil, refusal.New(connect.CodeInternal, "mac", "mac")
	}
	return res.Msg.GetMac(), nil
}

// linkID is the id of an UpstreamLink: a keyed hash of the issuer and the claim value, made over the boundary's mac
// key (0019 "Linking an upstream account", "The records"). The claim name is not in it, so a changed claim cannot
// make a second link for one account: the UpstreamPin refuses it (REQ-SUBJ-041). The id holds no personal data, and
// session never holds the key. It is 256 bits in lower-case base32, 52 characters.
func (k keys) linkID(ctx context.Context, issuer, value string) (string, error) {
	m, err := k.mac(ctx, labelUpstreamLink, lengthPrefixed(issuer, value))
	if err != nil {
		return "", err
	}
	return lowerBase32(m[:32]), nil
}

// pinID is the id of an UpstreamPin: a keyed hash of the issuer over the boundary's mac key, under a label of its own
// (0019 "The records").
func (k keys) pinID(ctx context.Context, issuer string) (string, error) {
	m, err := k.mac(ctx, labelUpstreamPin, lengthPrefixed(issuer))
	if err != nil {
		return "", err
	}
	return lowerBase32(m[:32]), nil
}

// agentGateID is the id of an AgentSessionGate: a keyed hash of the person's subject and the agent client, over the
// boundary's mac key, under a label of its own, so that the item names neither.
func (k keys) agentGateID(ctx context.Context, subject, clientID string) (string, error) {
	m, err := k.mac(ctx, labelAgentGate, lengthPrefixed(subject, clientID))
	if err != nil {
		return "", err
	}
	return lowerBase32(m[:32]), nil
}

// deviceID is the id of a DeviceCode: a keyed hash of the user code in its normal form, over the boundary's mac key, under a
// label of its own. A user code has 34 bits, so a plain hash of it could be read back from a copy of the store by trying them
// all; a keyed one cannot.
func (k keys) deviceID(ctx context.Context, userCode string) (string, error) {
	m, err := k.mac(ctx, labelUserCode, lengthPrefixed(userCode))
	if err != nil {
		return "", err
	}
	return lowerBase32(m[:32]), nil
}

// flowAddress is the address a short-lived piece of sign-in state is sealed to. The cookie key is the boundary's, so
// the tenant of the address is empty (tenant "-" in the text form). The kind and the id bind the envelope to one
// item: an envelope cut out of one cookie or code does not open as another.
func flowAddress(kind, id string) *typev2alpha1.Address {
	return &typev2alpha1.Address{Kind: kind, Id: id}
}

// sealFlow seals the message under the boundary's cookie key. It is for state that exists before any person is
// decided, or that policy needs in order to decide: key@ checks the cookie purpose by rule only, with no grant (D-5),
// because a tenant's data key would need the decision these facts are for.
func (k keys) sealFlow(ctx context.Context, kind, id string, m proto.Message) ([]byte, error) {
	return k.seal(ctx, "cookie", flowAddress(kind, id), m, nil)
}

// chainAddress is the address the sign-in facts of a session chain are sealed to: the chain, in its tenant. The tenant
// is part of the key and of the envelope, so another tenant's key does not open them.
func chainAddress(tenant, sid string) *typev2alpha1.Address {
	return &typev2alpha1.Address{Kind: chainKind, Tenant: tenant, Id: sid}
}

// sealChain seals the sign-in facts of a session chain under the chain key of the chain's tenant (0006, "Data keys").
// key@ checks the chain purpose by rule only once the tenant's key exists, because policy needs the facts to decide at a
// refresh. It makes the tenant's first key only under a grant that names the tenant and the operation seal, which is the
// grant of the decision that admitted this sign-in (the seal comes after the decision). The key is the tenant's, so a
// tenant's exit takes the facts with it. session seals and opens them, exchange opens them.
func (k keys) sealChain(ctx context.Context, tenant, sid string, m proto.Message, grant []byte) ([]byte, error) {
	return k.seal(ctx, "chain", chainAddress(tenant, sid), m, grant)
}

// openChain opens an envelope made by sealChain into m. errNotOurs says it did not open; any other error is key@
// unavailable.
func (k keys) openChain(ctx context.Context, tenant, sid string, envelope []byte, m proto.Message) error {
	return k.open(ctx, "chain", chainAddress(tenant, sid), envelope, m)
}

// seal seals the message under the key of a purpose that key@ checks by rule only (the boundary's cookie, a tenant's
// chain).
func (k keys) seal(ctx context.Context, purpose string, a *typev2alpha1.Address, m proto.Message, grant []byte) ([]byte, error) {
	pt, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return nil, refusal.New(connect.CodeInternal, "schema", "value")
	}
	res, err := k.c.Seal(ctx, connect.NewRequest(&keyv2alpha1.SealRequest{Purpose: purpose, Address: a, Plaintext: pt, Grant: grant}))
	clear(pt)
	if err != nil {
		return nil, fmt.Errorf("key seal %s: %w", purpose, err)
	}
	return res.Msg.GetEnvelope(), nil
}

// sealCredential seals a StaffPasskey under the tenant's credential key. A tenant's first key is made only under a grant that
// names the tenant, the caller and the operation seal (REQ-KEYS-260): the grant of the decision that admitted the sign-in is
// passed, and a key that exists needs none (REQ-KEYS-263).
func (k keys) sealCredential(ctx context.Context, a *typev2alpha1.Address, m proto.Message, grant []byte) ([]byte, error) {
	pt, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return nil, refusal.New(connect.CodeInternal, "schema", "value")
	}
	res, err := k.c.Seal(ctx, connect.NewRequest(&keyv2alpha1.SealRequest{Purpose: "credential", Address: a, Plaintext: pt, Grant: grant}))
	clear(pt)
	if err != nil {
		return nil, fmt.Errorf("key seal credential: %w", err)
	}
	return res.Msg.GetEnvelope(), nil
}

// openFlow opens an envelope made by sealFlow into m. errNotOurs says it did not open; any other error is key@
// unavailable.
func (k keys) openFlow(ctx context.Context, kind, id string, envelope []byte, m proto.Message) error {
	return k.open(ctx, "cookie", flowAddress(kind, id), envelope, m)
}

// flowItem is an envelope made by sealFlow, and the message to open it into.
type flowItem struct {
	kind, id string
	envelope []byte
	m        proto.Message
}

// openFlows opens several envelopes made by sealFlow in one call. key@ opens all or none, and errNotOurs does not say which of them
// is not ours.
func (k keys) openFlows(ctx context.Context, items ...flowItem) error {
	req := &keyv2alpha1.OpenRequest{}
	for _, it := range items {
		req.Items = append(req.Items, &keyv2alpha1.OpenItem{Purpose: "cookie", Address: flowAddress(it.kind, it.id), Envelope: it.envelope})
	}
	res, err := k.c.Open(ctx, connect.NewRequest(req))
	if err != nil {
		return openError(err)
	}
	pts := res.Msg.GetPlaintexts()
	defer func() {
		for _, pt := range pts {
			clear(pt)
		}
	}()
	if len(pts) != len(items) {
		return errNotOurs
	}
	for i, it := range items {
		if err := proto.Unmarshal(pts[i], it.m); err != nil {
			return errNotOurs
		}
	}
	return nil
}

// openAll opens envelopes of one purpose in one call, each at the address that at gives its id, under the grant; a
// purpose that key@ checks by rule only takes none. At most 64 (the bound of Open). key@ opens all or none: errNotOurs
// does not say which is not ours.
func (k keys) openAll(ctx context.Context, purpose string, at func(id string) *typev2alpha1.Address, grant []byte, items []flowItem) error {
	req := &keyv2alpha1.OpenRequest{Grant: grant}
	for _, it := range items {
		req.Items = append(req.Items, &keyv2alpha1.OpenItem{Purpose: purpose, Address: at(it.id), Envelope: it.envelope})
	}
	res, err := k.c.Open(ctx, connect.NewRequest(req))
	if err != nil {
		return openError(err)
	}
	pts := res.Msg.GetPlaintexts()
	defer func() {
		for _, pt := range pts {
			clear(pt)
		}
	}()
	if len(pts) != len(items) {
		return errNotOurs
	}
	for i, it := range items {
		if err := proto.Unmarshal(pts[i], it.m); err != nil {
			return errNotOurs
		}
	}
	return nil
}

// open opens an envelope of a purpose that key@ checks by rule only into m.
func (k keys) open(ctx context.Context, purpose string, a *typev2alpha1.Address, envelope []byte, m proto.Message) error {
	res, err := k.c.Open(ctx, connect.NewRequest(&keyv2alpha1.OpenRequest{Items: []*keyv2alpha1.OpenItem{{
		Purpose: purpose, Address: a, Envelope: envelope,
	}}}))
	if err != nil {
		return openError(err)
	}
	if len(res.Msg.GetPlaintexts()) != 1 {
		return errNotOurs
	}
	pt := res.Msg.GetPlaintexts()[0]
	defer clear(pt)
	if err := proto.Unmarshal(pt, m); err != nil {
		return errNotOurs
	}
	return nil
}

// openBytes opens the values of the items as they were sealed, at most openBatch of them: the plaintext of one that does not
// open is nil. key@ opens all or none, so a batch that it refuses is opened one by one. The caller clears the plaintexts.
func (k keys) openBytes(ctx context.Context, purpose string, at func(id string) *typev2alpha1.Address, grant []byte, items []*storev2alpha1.Item) ([][]byte, error) {
	open := func(items []*storev2alpha1.Item) ([][]byte, error) {
		req := &keyv2alpha1.OpenRequest{Grant: grant}
		for _, it := range items {
			req.Items = append(req.Items, &keyv2alpha1.OpenItem{Purpose: purpose, Address: at(it.GetAddress().GetId()), Envelope: it.GetValue()})
		}
		res, err := k.c.Open(ctx, connect.NewRequest(req))
		if err != nil {
			return nil, openError(err)
		}
		if len(res.Msg.GetPlaintexts()) != len(items) {
			return nil, errNotOurs
		}
		return res.Msg.GetPlaintexts(), nil
	}
	out, err := open(items)
	if err == nil {
		for i := range out {
			if out[i] == nil {
				out[i] = []byte{}
			}
		}
		return out, nil
	}
	if !errors.Is(err, errNotOurs) {
		return nil, err
	}
	out = make([][]byte, len(items))
	for i := range items {
		one, err := open(items[i : i+1])
		switch {
		case errors.Is(err, errNotOurs):
		case err != nil:
			return nil, err
		default:
			// A record of no bytes is opened all the same.
			out[i] = append([]byte{}, one[0]...)
		}
	}
	return out, nil
}

// sealData seals the message under the tenant's data key. key@ requires the sealed grant of the decision that allows
// the write (D-5: a tenant purpose on a tenant address).
func (k keys) sealData(ctx context.Context, kind, tenant, id string, m proto.Message, grant []byte) ([]byte, error) {
	pt, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return nil, refusal.New(connect.CodeInternal, "schema", "value")
	}
	res, err := k.c.Seal(ctx, connect.NewRequest(&keyv2alpha1.SealRequest{
		Purpose: "data", Address: &typev2alpha1.Address{Kind: kind, Tenant: tenant, Id: id}, Plaintext: pt, Grant: grant,
	}))
	clear(pt)
	if err != nil {
		return nil, fmt.Errorf("key seal data: %w", err)
	}
	return res.Msg.GetEnvelope(), nil
}

// openData opens an envelope that store@ holds for a sealed kind.
func (k keys) openData(ctx context.Context, kind, tenant, id string, envelope []byte, m proto.Message, grant []byte) error {
	res, err := k.c.Open(ctx, connect.NewRequest(&keyv2alpha1.OpenRequest{Items: []*keyv2alpha1.OpenItem{{
		Purpose: "data", Address: &typev2alpha1.Address{Kind: kind, Tenant: tenant, Id: id}, Envelope: envelope,
	}}, Grant: grant}))
	if err != nil {
		return openError(err)
	}
	if len(res.Msg.GetPlaintexts()) != 1 {
		return errNotOurs
	}
	pt := res.Msg.GetPlaintexts()[0]
	defer clear(pt)
	if err := proto.Unmarshal(pt, m); err != nil {
		return errNotOurs
	}
	return nil
}

// openError maps the refusal of Open: reason "open" is a value that is not ours, anything else is key@ failing.
func openError(err error) error {
	if r, ok := refusal.Reason(err); ok && r == "open" && connect.CodeOf(err) == connect.CodePermissionDenied {
		return errNotOurs
	}
	return fmt.Errorf("key open: %w", err)
}
