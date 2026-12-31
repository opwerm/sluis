package writerd

import "sluis.id/kits/go/kernelclock"

// kernelClock is what the kernel says of its clock (kits/go/kernelclock). The unit's system-call filter may refuse the call; the
// observation then says it saw nothing, and the writer still seals (the seal entry records "observed": false).
func kernelClock() clockObservation { return clockObservation(kernelclock.Read()) }
