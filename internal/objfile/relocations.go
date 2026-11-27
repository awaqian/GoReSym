/*Copyright (C) 2022 Mandiant, Inc. All Rights Reserved.*/
package objfile

import (
	"fmt"
	"io"
	"sort"

	"github.com/mandiant/GoReSym/internal/debug/elf"
)

type pointerRelocation struct {
	offset int64
	value  []byte
}

// relocatedReader presents the preferred-address image without changing the
// input file. External linkers leave PIE pointers in dynamic relocation tables.
type relocatedReader struct {
	io.ReaderAt
	patches []pointerRelocation
}

func (r *relocatedReader) ReadAt(buf []byte, offset int64) (int, error) {
	n, err := r.ReaderAt.ReadAt(buf, offset)
	i := sort.Search(len(r.patches), func(i int) bool { return r.patches[i].offset+int64(len(r.patches[i].value)) > offset })
	for ; i < len(r.patches) && r.patches[i].offset < offset+int64(n); i++ {
		p := r.patches[i]
		for j, b := range p.value {
			at := p.offset + int64(j) - offset
			if at >= 0 && at < int64(n) {
				buf[at] = b
			}
		}
	}
	return n, err
}

func elfRelocatedReader(r io.ReaderAt, f *elf.File) (io.ReaderAt, error) {
	var relative, absolute uint32
	switch f.Machine {
	case elf.EM_X86_64:
		relative, absolute = 8, 1
	case elf.EM_AARCH64:
		relative, absolute = 1027, 257
	case elf.EM_386:
		relative, absolute = 8, 1
	case elf.EM_ARM:
		relative, absolute = 23, 2
	default:
		return r, nil
	}
	p := 4
	if f.Class == elf.ELFCLASS64 {
		p = 8
	}
	var patches []pointerRelocation
	for _, sec := range f.Sections {
		if sec.Type != elf.SHT_RELA && sec.Type != elf.SHT_REL {
			continue
		}
		if sec.Flags&elf.SHF_ALLOC == 0 {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			return nil, err
		}
		stride := 2 * p
		if sec.Type == elf.SHT_RELA {
			stride += p
		}
		if len(data)%stride != 0 {
			return nil, fmt.Errorf("invalid ELF relocation table %s", sec.Name)
		}
		var symbols []byte
		if int(sec.Link) < len(f.Sections) {
			symbols, _ = f.Sections[sec.Link].Data()
		}
		read := func(b []byte) uint64 {
			if p == 8 {
				return f.ByteOrder.Uint64(b)
			}
			return uint64(f.ByteOrder.Uint32(b))
		}
		for i := 0; i < len(data); i += stride {
			address, info := read(data[i:]), read(data[i+p:])
			kind, symbol := uint32(info&0xff), info>>8
			if p == 8 {
				kind, symbol = uint32(info), info>>32
			}
			if kind != relative && kind != absolute {
				continue
			}
			var offset uint64
			found := false
			for _, seg := range f.Progs {
				if seg.Type == elf.PT_LOAD && address >= seg.Vaddr && address-seg.Vaddr <= seg.Filesz && uint64(p) <= seg.Filesz-(address-seg.Vaddr) {
					offset, found = seg.Off+address-seg.Vaddr, true
					break
				}
			}
			if !found {
				continue
			} // Zero-fill storage has no bytes to patch.
			var value uint64
			if sec.Type == elf.SHT_RELA {
				value = read(data[i+2*p:])
			} else {
				buf := make([]byte, p)
				if _, err := r.ReadAt(buf, int64(offset)); err != nil {
					return nil, err
				}
				value = read(buf)
			}
			if kind == absolute {
				size, valueOffset, shndxOffset := uint64(16), uint64(4), uint64(14)
				if p == 8 {
					size, valueOffset, shndxOffset = 24, 8, 6
				}
				if symbol >= uint64(len(symbols))/size {
					continue
				}
				sym := symbols[symbol*size : (symbol+1)*size]
				if f.ByteOrder.Uint16(sym[shndxOffset:]) == 0 {
					continue
				} // Unresolved import.
				value += read(sym[valueOffset:])
			}
			buf := make([]byte, p)
			if p == 8 {
				f.ByteOrder.PutUint64(buf, value)
			} else {
				f.ByteOrder.PutUint32(buf, uint32(value))
			}
			patches = append(patches, pointerRelocation{int64(offset), buf})
		}
	}
	if len(patches) == 0 {
		return r, nil
	}
	sort.Slice(patches, func(i, j int) bool { return patches[i].offset < patches[j].offset })
	return &relocatedReader{ReaderAt: r, patches: patches}, nil
}
