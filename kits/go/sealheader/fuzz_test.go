package sealheader

import (
	"encoding/binary"
	"testing"
)

// FuzzGeneration gives the header reader any octets: it never fails, and what it reads is what the octets say.
func FuzzGeneration(f *testing.F) {
	for _, seed := range [][]byte{
		nil,
		{version, Data},
		append([]byte{version, Data, 0, 0, 0, 1}, make([]byte, 28)...),
		append([]byte{version, Credential, 0xff, 0xff, 0xff, 0xff}, make([]byte, 28)...),
		append([]byte{version, Data, 0, 0, 0, 0}, make([]byte, 28)...),
	} {
		f.Add(seed, Data)
		f.Add(seed, Credential)
	}
	f.Fuzz(func(t *testing.T, envelope []byte, purpose byte) {
		g, ok := Generation(envelope, purpose)
		if !ok {
			if g != 0 {
				t.Fatalf("refused, with generation %d", g)
			}
			return
		}
		if g == 0 || len(envelope) < minLen || envelope[0] != version || envelope[1] != purpose ||
			g != binary.BigEndian.Uint32(envelope[2:6]) {
			t.Fatalf("read %d of % x for purpose %d", g, envelope, purpose)
		}
	})
}
