// Package kernelclock asks the kernel how well its clock is disciplined, without changing it (adjtimex with no mode).
//
// A board with no battery clock starts at a time that is not the time. So what records a time that others act on, or judges a wait by the
// clock, asks here first. A unit whose system-call filter or ProtectClock= refuses the call gets an observation that saw nothing.
package kernelclock

// Observation is what the kernel said.
type Observation struct {
	Observed     bool  // the kernel was asked and answered
	Synced       bool  // the kernel says its clock is synchronised
	OffsetMicros int64 // the kernel's estimate of the offset, in microseconds
}
