//go:build sluis_test

package keyd

import (
	"context"
	"path/filepath"
	"testing"

	"atoom.id/common/codec"

	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/kits/go/rpc"
)

// No service of the admin socket repeats a value of a JSON request that it cannot read.
func TestTheAdminSocketDoesNotEchoAnUnreadableJSONRequest(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	hc, url := rpc.Dial(filepath.Join(n.runDir, adminSocketName))
	for _, procedure := range []string{
		keyv2alpha1connect.KeyAdminServiceRevokeProcedure,
		keyv2alpha1connect.KeyHandoffServiceInstallProcedure,
		keyv2alpha1connect.KeyStatusServiceStatusProcedure,
	} {
		if err := codec.CheckNoEcho(context.Background(), hc, url, procedure); err != nil {
			t.Errorf("%s: %v", procedure, err)
		}
	}
}
