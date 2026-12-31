//go:build !linux

package kernelclock

// Read has nothing to ask on a system without adjtimex: the programs run on Linux only, and this file lets the packages build elsewhere.
func Read() Observation { return Observation{} }
