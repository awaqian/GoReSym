package objfile

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/mandiant/GoReSym/debug/elf"
)

type descriptorMemory struct {
	rawFile
	data []byte
}

func (m *descriptorMemory) read_memory(address, size uint64) ([]byte, error) {
	if address > uint64(len(m.data)) || size > uint64(len(m.data))-address {
		return nil, fmt.Errorf("unmapped address")
	}
	return m.data[address : address+size], nil
}

func TestDescriptorSize(t *testing.T) {
	for _, is64 := range []bool{false, true} {
		for _, little := range []bool{false, true} {
			p, base := 4, 32
			if is64 {
				p, base = 8, 48
			}
			var order binary.ByteOrder = binary.BigEndian
			if little {
				order = binary.LittleEndian
			}
			for _, kind := range []Kind{Int, Array, Chan, Map, Pointer, Slice, Func, Struct, Interface} {
				t.Run(fmt.Sprintf("%v/%v/%s", is64, little, kind), func(t *testing.T) {
					data := make([]byte, 256)
					data[2*p+7] = byte(kind)
					want := base
					switch kind {
					case Array:
						want += 3 * p
					case Chan:
						want += 2 * p
					case Map:
						want += 11 * p
					case Pointer, Slice:
						want += p
					case Func:
						order.PutUint16(data[base:], 2)
						order.PutUint16(data[base+2:], 0x8001) // variadic flag is not a count
						want += p + 3*p
					case Struct, Interface:
						if is64 {
							order.PutUint64(data[base+2*p:], 3)
						} else {
							order.PutUint32(data[base+2*p:], 3)
						}
						want += 4 * p
						if kind == Struct {
							want += 9 * p
						} else {
							want += 24
						}
					}
					e := &Entry{raw: &descriptorMemory{data: data}}
					got, err := e.descriptorSize(0, is64, little)
					if err != nil || got != uint64(want) {
						t.Fatalf("size=%d err=%v want=%d", got, err, want)
					}
				})
			}
		}
	}
	data := make([]byte, 256)
	data[20], data[23] = byte(tflagUncommon), byte(Func)
	binary.LittleEndian.PutUint16(data[48:], 2)
	binary.LittleEndian.PutUint16(data[50:], 2)
	binary.LittleEndian.PutUint16(data[60:], 3) // UncommonType.Mcount
	e := &Entry{raw: &descriptorMemory{data: data}}
	if got, err := e.descriptorSize(0, true, true); err != nil || got != 152 {
		t.Fatalf("uncommon size=%d err=%v", got, err)
	}
	data[23] = 0
	if _, err := e.descriptorSize(0, true, true); err == nil {
		t.Fatal("accepted invalid type kind")
	}
}

func TestELFRelativePointerImage(t *testing.T) {
	// Minimal PIE with one file-backed load and one RELA pointer relocation.
	data := make([]byte, 640)
	copy(data, []byte("\x7fELF\x02\x01\x01"))
	bo := binary.LittleEndian
	bo.PutUint16(data[16:], uint16(elf.ET_DYN))
	bo.PutUint16(data[18:], uint16(elf.EM_X86_64))
	bo.PutUint32(data[20:], 1)
	bo.PutUint64(data[32:], 64)  // program headers
	bo.PutUint64(data[40:], 512) // section headers
	bo.PutUint16(data[52:], 64)
	bo.PutUint16(data[54:], 56)
	bo.PutUint16(data[56:], 1)
	bo.PutUint16(data[58:], 64)
	bo.PutUint16(data[60:], 2)
	bo.PutUint32(data[64:], uint32(elf.PT_LOAD))
	bo.PutUint32(data[68:], uint32(elf.PF_R|elf.PF_W))
	bo.PutUint64(data[80:], 0x1000)
	bo.PutUint64(data[96:], uint64(len(data)))
	bo.PutUint64(data[104:], uint64(len(data)))
	bo.PutUint64(data[256:], 0x1080) // relocation target
	bo.PutUint64(data[264:], 8)      // R_X86_64_RELATIVE
	bo.PutUint64(data[272:], 0x12345678)
	bo.PutUint32(data[580:], uint32(elf.SHT_RELA))
	bo.PutUint64(data[584:], uint64(elf.SHF_ALLOC))
	bo.PutUint64(data[600:], 256)
	bo.PutUint64(data[608:], 24)
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	r, err := elfRelocatedReader(bytes.NewReader(data), f)
	if err != nil {
		t.Fatal(err)
	}
	// Read across both edges of the pointer; only overlapping bytes change.
	buf := make([]byte, 12)
	if _, err := r.ReadAt(buf, 126); err != nil {
		t.Fatal(err)
	}
	if bo.Uint64(buf[2:]) != 0x12345678 || buf[0] != 0 || buf[11] != 0 {
		t.Fatalf("relocation bytes %x", buf)
	}
	if bo.Uint64(data[128:]) != 0 {
		t.Fatal("original file image was modified")
	}
	partial := make([]byte, 3)
	if _, err := r.ReadAt(partial, 129); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(partial, []byte{0x56, 0x34, 0x12}) {
		t.Fatalf("partial relocation %x", partial)
	}
}

func TestModernPclntabCompatibility(t *testing.T) {
	for _, version := range []string{"1.27.3", "1.28rc1", "go1.28-20261102-RC00"} {
		if !IsValidLayoutForRuntime("1.20", version) || IsValidLayoutForRuntime("1.18", version) {
			t.Fatalf("incorrect magic compatibility for %s", version)
		}
	}
}
