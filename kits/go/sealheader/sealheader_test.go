package sealheader

import "testing"

func TestGeneration(t *testing.T) {
	sealed := append([]byte{0x01, Data, 0, 0, 1, 2}, make([]byte, 28)...)
	if g, ok := Generation(sealed, Data); !ok || g != 258 {
		t.Fatalf("Generation = %d, %v", g, ok)
	}
	zero := append([]byte{0x01, Data, 0, 0, 0, 0}, make([]byte, 28)...)
	version := append([]byte{0x02, Data, 0, 0, 0, 1}, make([]byte, 28)...)
	for name, e := range map[string][]byte{"short": sealed[:33], "empty": nil, "generation 0": zero, "version": version} {
		if _, ok := Generation(e, Data); ok {
			t.Errorf("%s: read", name)
		}
	}
	if _, ok := Generation(sealed, Credential); ok {
		t.Error("an envelope of another purpose was read")
	}
}
