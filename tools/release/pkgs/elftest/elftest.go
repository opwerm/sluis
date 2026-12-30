// Package elftest makes the smallest dynamic executable that debug/elf reads, for the tests of the release tools: they hold a native
// executable to the libraries and the glibc symbols it asks for, and no test may need a C compiler.
package elftest

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
)

// CardLibraries are what the card driver links.
var CardLibraries = []string{"libpcsclite.so.1", "libc.so.6"}

// Card is an executable as the native build makes the card driver: for the machine, with the version in it, the libraries of
// CardLibraries and one symbol of GLIBC_2.34.
func Card(machine elf.Machine, version string) []byte {
	return Dynamic(machine, version, CardLibraries, "GLIBC_2.34")
}

// Dynamic is an executable that asks for a dynamic loader, for the libraries and for one symbol of the C library at symbolVersion.
func Dynamic(machine elf.Machine, version string, libraries []string, symbolVersion string) []byte {
	le := binary.LittleEndian
	strs := []byte{0}
	str := func(s string) uint32 {
		at := len(strs)
		strs = append(append(strs, s...), 0)
		return uint32(at) //nolint:gosec // a table of a few names
	}
	var dynamic []byte
	for _, l := range libraries {
		dynamic = le.AppendUint64(dynamic, uint64(elf.DT_NEEDED))
		dynamic = le.AppendUint64(dynamic, uint64(str(l)))
	}
	dynamic = append(dynamic, make([]byte, 16)...) // DT_NULL
	symbols := make([]byte, 48)                    // the null symbol, and the one below, which is undefined
	le.PutUint32(symbols[24:], str("the_symbol"))
	symbols[28] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
	need := make([]byte, 32) // one Verneed and its one Vernaux
	le.PutUint16(need[0:], 1)
	le.PutUint16(need[2:], 1)
	le.PutUint32(need[4:], str("libc.so.6"))
	le.PutUint32(need[8:], 16)
	le.PutUint16(need[22:], 2)
	le.PutUint32(need[24:], str(symbolVersion))

	const header, program, section = 64, 56, 64
	var body bytes.Buffer
	at := func() uint64 { return uint64(header + 2*program + body.Len()) } //nolint:gosec // a file of a few hundred bytes
	var sections []byte
	add := func(kind elf.SectionType, link uint32, entry uint64, data []byte) {
		for body.Len()%8 != 0 {
			body.WriteByte(0)
		}
		h := make([]byte, section)
		le.PutUint32(h[4:], uint32(kind))
		le.PutUint64(h[24:], at())
		le.PutUint64(h[32:], uint64(len(data)))
		le.PutUint32(h[40:], link)
		le.PutUint64(h[56:], entry)
		sections = append(sections, h...)
		body.Write(data)
	}
	interp := at()
	body.WriteString("/lib/ld.so\x00sluis test executable " + version + "\n")
	sections = append(sections, make([]byte, section)...)
	add(elf.SHT_STRTAB, 0, 0, strs) // section 1, which the others link to
	add(elf.SHT_DYNAMIC, 1, 16, dynamic)
	add(elf.SHT_DYNSYM, 1, 24, symbols)
	add(elf.SHT_GNU_VERSYM, 3, 2, []byte{0, 0, 2, 0})
	add(elf.SHT_GNU_VERNEED, 1, 0, need)
	for body.Len()%8 != 0 {
		body.WriteByte(0)
	}

	h := make([]byte, header+2*program)
	copy(h, []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)})
	le.PutUint16(h[16:], uint16(elf.ET_EXEC))
	le.PutUint16(h[18:], uint16(machine))
	le.PutUint32(h[20:], 1)
	le.PutUint64(h[32:], header)
	le.PutUint64(h[40:], at())
	le.PutUint16(h[52:], header)
	le.PutUint16(h[54:], program)
	le.PutUint16(h[56:], 2)
	le.PutUint16(h[58:], section)
	le.PutUint16(h[60:], uint16(len(sections)/section)) //nolint:gosec // six
	le.PutUint16(h[62:], 1)
	for i, p := range []struct {
		kind uint32
		off  uint64
		size uint64
	}{{uint32(elf.PT_LOAD), 0, at()}, {uint32(elf.PT_INTERP), interp, 11}} {
		ph := h[header+i*program:]
		le.PutUint32(ph[0:], p.kind)
		le.PutUint32(ph[4:], uint32(elf.PF_R))
		le.PutUint64(ph[8:], p.off)
		le.PutUint64(ph[32:], p.size)
		le.PutUint64(ph[40:], p.size)
	}
	return append(append(h, body.Bytes()...), sections...)
}
