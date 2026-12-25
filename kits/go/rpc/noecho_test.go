//go:build sluis_test

package rpc_test

import (
	"context"
	"testing"

	"atoom.id/common/codec"

	"sluis.id/kits/conformance/kit/gen/go/sluis/conformance/v2alpha1/conformancev2alpha1connect"
	"sluis.id/kits/go/rpc"
)

// A server built with HandlerOptions never repeats a value of a JSON request that it cannot read.
func TestAnUnreadableJSONRequestIsNotEchoed(t *testing.T) {
	cfg := rpc.WithNameResolver(rpc.ServerConfig{Actor: "policy", Boundary: "dev"}, asSelf("exchange", 0))
	rec := newRecorder()
	socket, _ := start(t, cfg, rec)

	hc, url := rpc.Dial(socket)
	if err := codec.CheckNoEcho(context.Background(), hc, url, conformancev2alpha1connect.EchoServiceEchoProcedure); err != nil {
		t.Fatal(err)
	}
	none(t, rec.calls, "a malformed request")
}
