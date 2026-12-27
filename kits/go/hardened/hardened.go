// Package hardened hardens a process that holds opened keys or a PIN, before it opens the first of them. The steps are atoom's
// common/harden (atoom's record 0049): the process is not dumpable and writes no core file, it has no heap profile and no debug
// endpoint, and its memory stays out of swap.
package hardened

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"atoom.id/common/harden"
)

// swapLossGrace is how long a process has to wipe and close after its context is cancelled; atoom's package gives its hook a few
// seconds and then exits.
const swapLossGrace = 2 * time.Second

// Process hardens the process. A step that fails is an error, and the caller must not start. The memory is locked, or it is on a host or
// in a cgroup without swap, which a watcher keeps checking: when that watcher finds swap, it cancels the returned context and the process
// exits with harden.ExitCodeSwapLoss.
func Process(ctx context.Context) (context.Context, context.CancelFunc, error) {
	report, err := harden.Process()
	if err != nil {
		return nil, nil, fmt.Errorf("the process cannot be hardened, so it does not start: %w", err)
	}
	slog.Info("process hardened", "steps", report.String())
	ctx, stop := context.WithCancel(ctx)
	harden.OnSwapLoss(func(reason error) {
		slog.Error("swap found while running without a memory lock, stopping", "err", reason)
		stop()
		time.Sleep(swapLossGrace)
	})
	return ctx, stop, nil
}
