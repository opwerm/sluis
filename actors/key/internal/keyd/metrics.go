package keyd

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

// metricRevocationRemoved is the name of the counter of the keys that a key revocation declaration of the source stopped
// naming after key@ had seen them revoked (declaration.go). The page on it is a rule of the platform's alerting and not of
// this repository. It has no label: no metric of sluis is labelled by a key id, and a key id in a label is a series for each
// key that was ever revoked (the audit fact carries the key id).
const metricRevocationRemoved = "sluis_key_revocation_removed_total"

// metrics holds the counters of key@. They are read in the Prometheus text format (text format 0.0.4) from /metrics on the
// admin socket, which is served to root alone (admin.go).
type metrics struct {
	revocationRemoved atomic.Uint64
}

// text is the Prometheus text exposition of the counters.
func (m *metrics) text() string {
	return fmt.Sprintf("# HELP %[1]s Keys that key@ saw revoked and that the key revocation declaration of the config source no longer names.\n"+
		"# TYPE %[1]s counter\n%[1]s %[2]d\n", metricRevocationRemoved, m.revocationRemoved.Load())
}

// handler serves the counters.
func (m *metrics) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = fmt.Fprint(w, m.text())
	})
}
