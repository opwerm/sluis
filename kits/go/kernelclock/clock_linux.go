//go:build linux

package kernelclock

import "syscall"

// The bits of timex.status the observation reads (adjtimex(2)).
const (
	staUnsync = 0x0040 // STA_UNSYNC: the clock is not synchronised
	staNano   = 0x2000 // STA_NANO: the offset is in nanoseconds
	timeError = 5      // TIME_ERROR: the clock is not synchronised
)

// Read asks the kernel. An answer that could not be had is the zero observation.
func Read() Observation {
	var tx syscall.Timex
	state, err := syscall.Adjtimex(&tx)
	if err != nil {
		return Observation{}
	}
	return fromTimex(tx.Offset, tx.Status, state)
}

// fromTimex turns what adjtimex answered into the observation: the offset in microseconds (the kernel counts
// nanoseconds when STA_NANO is set), and synchronised when neither STA_UNSYNC nor the TIME_ERROR state says not.
func fromTimex(offset int64, status int32, state int) Observation {
	if status&staNano != 0 {
		offset /= 1000
	}
	return Observation{Observed: true, Synced: status&staUnsync == 0 && state != timeError, OffsetMicros: offset}
}
