package objfile

import (
	"encoding/binary"
	"fmt"
	"io"
	"testing"
)

type moduleMemory struct {
	rawFile
	regions map[uint64][]byte
}

func (m moduleMemory) read_memory(address, size uint64) ([]byte, error) {
	data := m.regions[address]
	if uint64(len(data)) < size {
		return nil, io.ErrUnexpectedEOF
	}
	return data[:size], nil
}

// Exercise actual memory validation, especially the zero-filled fields that
// used to let an incorrect layout pass when the compiler version was absent.
func TestModernModuleLayouts(t *testing.T) {
	for _, release := range []struct{ minor, textsects int }{{25, 41}, {26, 42}, {27, 45}} {
		for _, ptrSize := range []int{4, 8} {
			for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
				t.Run(fmt.Sprintf("go1.%d/%d/%s", release.minor, ptrSize, order), func(t *testing.T) {
					putWord := func(data []byte, word int, value uint64) {
						if ptrSize == 4 {
							order.PutUint32(data[word*ptrSize:], uint32(value))
						} else {
							order.PutUint64(data[word*ptrSize:], value)
						}
					}
					data := make([]byte, 50*ptrSize)
					putWord(data, 16, 0x2000) // ftab
					putWord(data, 20, 0x4010) // minpc = text + entryOff
					putWord(data, 22, 0x4000) // text
					putWord(data, release.textsects, 0x3000)
					putWord(data, release.textsects+1, 1)
					putWord(data, release.textsects+2, 1)
					entry := make([]byte, 4)
					order.PutUint32(entry, 0x10)
					section := make([]byte, 3*ptrSize)
					putWord(section, 1, 0x1000)
					putWord(section, 2, 0x4000)
					f := &File{raw: moduleMemory{regions: map[uint64][]byte{0x2000: entry, 0x3000: section}}}
					for _, minor := range []int{release.minor, 0, 28} {
						matches := 0
						for _, layout := range moduleLayouts("1.20", minor) {
							base, err := f.validateModule(data, layout, ptrSize, order)
							if err == nil {
								matches++
								if base != 0x4000 || layout.textsects != release.textsects {
									t.Fatalf("accepted wrong layout: %+v", layout)
								}
							}
						}
						if matches != 1 {
							t.Fatalf("version hint %d: %d valid layouts, want 1", minor, matches)
						}
					}
					putWord(data, 20, 0x5000)
					for _, layout := range moduleLayouts("1.20", 0) {
						if _, err := f.validateModule(data, layout, ptrSize, order); err == nil {
							t.Fatal("accepted a mismatched minpc")
						}
					}
				})
			}
		}
	}
}
