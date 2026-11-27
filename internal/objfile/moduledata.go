// Copyright (C) 2022 Mandiant, Inc. All Rights Reserved.
package objfile

import (
	"encoding/binary"
	"fmt"

	"github.com/mandiant/GoReSym/internal/gosym"
)

// Only the fields needed to validate function addresses are retained. Offsets
// are in pointer-sized words, shared by the 32-bit and 64-bit layouts.
type moduleLayout struct {
	ftab, minpc, text, textsects int
}

func moduleLayouts(layout string, minor int) []moduleLayout {
	switch layout {
	case "1.2":
		return []moduleLayout{{3, 10, 12, 0}}
	case "1.16":
		return []moduleLayout{{16, 20, 22, 0}}
	case "1.18":
		return []moduleLayout{{16, 20, 22, 39}}
	case "1.20":
		// Verified against runtime/symtab.go in go1.26.11 and go1.27.4.
		// Go 1.26 adds epclntab. Go 1.27 adds typedesclen and the itab
		// offset/size before textsectmap; the pclntab magic stays unchanged.
		if minor == 27 {
			return []moduleLayout{{16, 20, 22, 45}}
		}
		if minor == 26 {
			return []moduleLayout{{16, 20, 22, 42}}
		}
		if minor == 0 || minor > 27 {
			// Missing metadata and future development builds must pass actual
			// structure validation; do not assume the newest known layout.
			return []moduleLayout{{16, 20, 22, 41}, {16, 20, 22, 42}, {16, 20, 22, 45}}
		}
		return []moduleLayout{{16, 20, 22, 41}}
	}
	return nil
}

func (f *File) textBase(candidate PclntabCandidate, tab *gosym.Table, minor int) (uint64, uint64, error) {
	line := tab.Go12line
	is64 := line.Ptrsize == 8
	little := line.Binary == binary.LittleEndian
	var ignored []uint64
	for attempt := 0; attempt < 16; attempt++ {
		md, err := f.raw.moduledata_scan(candidate.PclntabVA, is64, little, ignored)
		if err != nil {
			break
		}
		ignored = append(ignored, md.ModuledataVA)
		for _, layout := range moduleLayouts(line.Version.String(), minor) {
			base, err := f.validateModule(md.Moduledata, layout, int(line.Ptrsize), line.Binary)
			if err == nil {
				return base, md.ModuledataVA, nil
			}
		}
	}
	return 0, 0, fmt.Errorf("moduledata not found")
}

func readWord(data []byte, word, ptrSize int, order binary.ByteOrder) (uint64, error) {
	offset := word * ptrSize
	if word < 0 || offset < 0 || offset > len(data)-ptrSize {
		return 0, fmt.Errorf("truncated moduledata")
	}
	if ptrSize == 4 {
		return uint64(order.Uint32(data[offset:])), nil
	}
	return order.Uint64(data[offset:]), nil
}

func (f *File) validateModule(data []byte, layout moduleLayout, ptrSize int, order binary.ByteOrder) (uint64, error) {
	ftab, err := readWord(data, layout.ftab, ptrSize, order)
	if err != nil {
		return 0, err
	}
	minpc, err := readWord(data, layout.minpc, ptrSize, order)
	if err != nil {
		return 0, err
	}
	text, err := readWord(data, layout.text, ptrSize, order)
	if err != nil {
		return 0, err
	}
	if text == 0 || minpc == 0 || ftab == 0 {
		return 0, fmt.Errorf("empty moduledata")
	}
	size := ptrSize
	if layout.textsects != 0 {
		size = 4
	}
	entry, err := f.raw.read_memory(ftab, uint64(size))
	if err != nil {
		return 0, err
	}
	first, err := readWord(entry, 0, size, order)
	if err != nil {
		return 0, err
	}
	if layout.textsects != 0 {
		offset := first
		first += text
		sects, err := readWord(data, layout.textsects, ptrSize, order)
		if err != nil {
			return 0, err
		}
		count, err := readWord(data, layout.textsects+1, ptrSize, order)
		if err != nil {
			return 0, err
		}
		capacity, err := readWord(data, layout.textsects+2, ptrSize, order)
		if err != nil {
			return 0, err
		}
		// The linker emits at least one text section. A zero here often means
		// we read an unrelated field using the wrong Go release's offsets.
		if sects == 0 || count == 0 || count > 256 || capacity < count {
			return 0, fmt.Errorf("invalid text section count")
		}
		for i := uint64(0); i < count; i++ {
			section, err := f.raw.read_memory(sects+i*uint64(3*ptrSize), uint64(3*ptrSize))
			if err != nil {
				return 0, err
			}
			start, _ := readWord(section, 0, ptrSize, order)
			end, _ := readWord(section, 1, ptrSize, order)
			base, _ := readWord(section, 2, ptrSize, order)
			if count > 1 && offset >= start && (offset < end || i == count-1 && offset == end) {
				first = base + offset - start
			}
		}
	}
	if first != minpc {
		return 0, fmt.Errorf("moduledata minpc mismatch")
	}
	return text, nil
}
