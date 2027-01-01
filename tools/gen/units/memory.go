package main

import "fmt"

// The memory limit of every unit, in MiB (MemoryMax=), by template. This table is the one place that sets it, and
// docs/runtimes/bare-metal.md ("The memory limits") says how each number was made, which of them are estimates, and what their sum
// means on a board; TestThePageShowsTheMemoryLimits holds the two together.
//
// The limit is a fuse and not a reservation. It stops one unit that leaks from taking the memory of its neighbours on a small board;
// the kernel then ends that unit alone, and Restart=on-failure starts it again. So it is far above what the unit was seen to hold,
// and the sum of the limits is more than a board has. A unit with no row fails the generator: a new unit cannot come without one.
var memoryMax = map[string]int{
	"sluis-drv-exporter-dir@.service":         64,
	"sluis-drv-exporter-fs@.service":          64,
	"sluis-drv-exporter-s3@.service":          128,
	"sluis-drv-exporter-s3-copy@.service":     128,
	"sluis-drv-exporter-fs-copy@.service":     64,
	"sluis-drv-exporter-fs-log@.service":      64,
	"sluis-drv-indexer-fs@.service":           64,
	"sluis-drv-indexer-sqlite@.service":       64,
	"sluis-drv-key-software@.service":         96,
	"sluis-drv-key-yubikey-piv@.service":      128,
	"sluis-drv-store-credential@.service":     64,
	"sluis-drv-store-file@.service":           64,
	"sluis-drv-store-rqlite-durable@.service": 64,
	"sluis-drv-store-rqlite-temp@.service":    64,
	"sluis-drv-writer-fs@.service":            64,
	"sluis-drv-writer-spool@.service":         64,
	"sluis-exporter@.service":                 96,
	"sluis-store@.service":                    256,
	"sluis-key@.service":                      128,
	"sluis-indexer@.service":                  64,
	"sluis-reader@.service":                   96,
	"sluis-witness@.service":                  224,
	"sluis-writer@.service":                   224,
	"sluis-adapter-cloudflare@.service":       96,
	"sluis-adapter-github@.service":           128,
	"sluis-adapter-slack@.service":            128,
	"sluis-adapter-upstream-oidc@.service":    128,
	"sluis-ca@.service":                       64,
	"sluis-console@.service":                  96,
	"sluis-entry-audit@.service":              96,
	"sluis-entry-console@.service":            96,
	"sluis-entry@.service":                    96,
	"sluis-exchange@.service":                 96,
	"sluis-kv@.service":                       96,
	"sluis-policy@.service":                   128,
	"sluis-programs@.service":                 256,
	"sluis-session@.service":                  128,
	"sluis-signer@.service":                   96,
	"sluis-ssh-ca@.service":                   96,
}

// memory writes the limits of a unit. MemorySwapMax=0 is in every unit, whether or not it holds a secret today: without it a unit
// at its limit grows on into swap (compressed swap included), so the limit limits nothing, and what it held in memory reaches a disk.
// There is no MemoryHigh=: it slows a process down and does not end it, and nothing would report a signer that crawls, while a unit
// that the kernel ended is in the journal and starts again.
func (b *unitText) memory(template string) error {
	limit, ok := memoryMax[template]
	if !ok {
		return fmt.Errorf("%s has no memory limit: add a row to memoryMax", template)
	}
	b.line("# Memory (docs/runtimes/bare-metal.md, \"The memory limits\")")
	b.line("MemoryMax=%dM", limit)
	b.line("MemorySwapMax=0")
	return nil
}
