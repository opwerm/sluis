//go:build !sluis_test

package keyd

// withTestCallers does nothing in a normal build: the registry names every caller (testcallers_tagged.go).
func withTestCallers(*Server) {}
