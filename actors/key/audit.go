package main

import (
	"context"

	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"
	"sluis.id/actors/key/internal/keyd"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/rpc"
	"sluis.id/kits/go/version"
)

// The action table of key@ is a part of the table of sluis (docs/architecture/audit-actions.yaml, 0030 "The action
// table is code"): the class and the activity of each action, and the schema of its record, come from there.

// emitter adapts the emitter library to keyd.Auditor. Each event is emitted once: the library gives every call of Emit a
// new metadata.uid, so a second call for the same event would defeat the writer's dedup. Send can be called again: the
// message keeps the id that Prepare gave it.
type emitter struct{ e *audit.Emitter }

// newEmitter dials the audit transport's emit socket. key@ has no Keys client: it makes no pseudonym, and never
// sends a Subject.
func newEmitter(boundary, transportSocket string) (keyd.Auditor, error) {
	hc, url := rpc.Dial(transportSocket)
	e, err := audit.New(audit.Config{
		Actor: "key", Boundary: boundary, Release: version.Version,
		Transport: transportv1alpha1connect.NewTransportServiceClient(hc, url, rpc.ClientOptions()...),
	})
	if err != nil {
		return nil, err
	}
	return emitter{e}, nil
}

func (a emitter) Emit(ctx context.Context, ev keyd.Event) error { return keyd.EmitFact(ctx, a.e, ev) }

func (a emitter) Prepare(ctx context.Context, ev keyd.Event) (string, []byte, error) {
	return keyd.PrepareFact(ctx, a.e, ev)
}

func (a emitter) Send(ctx context.Context, id string, record []byte) error {
	return a.e.SendMessage(ctx, id, record)
}
