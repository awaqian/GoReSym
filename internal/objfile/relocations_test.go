package objfile

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/mandiant/GoReSym/internal/debug/elf"
)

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
