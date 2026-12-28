package keyd

import (
	"context"
	"net/http"
	"path/filepath"

	"connectrpc.com/connect"

	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/kits/go/adminsocket"
	"sluis.id/kits/go/configpayload"
)

// The admin socket of key@ is where an operator delivers a key revocation declaration on a node (ADR 0041, "A person
// declares, and a suspicion counts"): <run-dir>/admin.sock, mode 0600 in key@'s own run directory, served only to root,
// as the card driver's admin socket is (ADR 0006, "Touch and PIN"). It is not part of the actor call graph: the caller is
// a person with a shell on the node, whom the registry has no name for, and the peer is checked from the transport
// (SO_PEERCRED) before the request is read (kits/go/adminsocket). The new key of a KV store is asked for here too (rotate.go).
// No configuration is signed: the declaration is a plain document, and its authority is the path it travels, root on this node,
// who can tighten (a revocation is never undone) and cannot loosen.

// adminSocketName is the admin socket in the run directory.
const adminSocketName = adminsocket.Name

// adminReadLimit bounds a request on the admin socket: a declaration is at most configpayload.MaxDocument.
const adminReadLimit = configpayload.MaxDocument + 4096

// adminOptions are the options of a handler of the admin socket: the read limit and atoom's JSON codec.
func adminOptions(readMax int) []connect.HandlerOption { return adminsocket.HandlerOptions(readMax) }

// serveAdmin serves KeyAdminService on the admin socket until ctx ends.
func (s *Server) serveAdmin(ctx context.Context) error {
	// Every handler here is built with adminOptions: these are not rpc's options, which name atoom's codec too.
	hpath, h := keyv2alpha1connect.NewKeyAdminServiceHandler(s, adminOptions(adminReadLimit)...)
	mux := http.NewServeMux()
	mux.Handle(hpath, h)
	// The hand-off calls share the socket, and so the root-only guard (handoff.go).
	hopath, ho := keyv2alpha1connect.NewKeyHandoffServiceHandler(s, adminOptions(maxHandoffRequest)...)
	mux.Handle(hopath, ho)
	// The status call shares the socket, and so the root-only guard (status.go).
	stpath, st := keyv2alpha1connect.NewKeyStatusServiceHandler(s, adminOptions(adminReadLimit)...)
	mux.Handle(stpath, st)
	// The counters of key@ share the socket, and so the root-only guard: a scrape reads them there (metrics.go).
	mux.Handle("/metrics", s.metrics.handler())
	return adminsocket.Serve(ctx, filepath.Join(s.cfg.RunDir, adminSocketName), s.adminAllow, mux)
}

// adminPeerOf is the uid of the peer of an admin call, from the transport.
func adminPeerOf(ctx context.Context) (uint32, bool) { return adminsocket.PeerOf(ctx) }

// rootOnly is the rule of the admin socket: only root.
func rootOnly(uid uint32) bool { return adminsocket.RootOnly(uid) }
