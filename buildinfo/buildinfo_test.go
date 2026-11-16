package buildinfo

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/mandiant/GoReSym/debug/elf"
)

func TestBuildInfoIgnoresEmptyELFSegment(t *testing.T) {
	data := make([]byte, 384)
	copy(data, []byte("\x7fELF\x02\x01\x01"))
	bo := binary.LittleEndian
	bo.PutUint16(data[16:], uint16(elf.ET_DYN))
	bo.PutUint16(data[18:], uint16(elf.EM_X86_64))
	bo.PutUint32(data[20:], 1)
	bo.PutUint64(data[32:], 64)
	bo.PutUint16(data[52:], 64)
	bo.PutUint16(data[54:], 56)
	bo.PutUint16(data[56:], 2)
	// An empty GNU_STACK at address 0 must not match every virtual address.
	bo.PutUint32(data[64:], uint32(elf.PT_GNU_STACK))
	bo.PutUint32(data[120:], uint32(elf.PT_LOAD))
	bo.PutUint32(data[124:], uint32(elf.PF_R|elf.PF_W))
	bo.PutUint64(data[136:], 0x1000)
	bo.PutUint64(data[152:], uint64(len(data)))
	bo.PutUint64(data[160:], uint64(len(data)))
	copy(data[256:], buildInfoMagic)
	data[270], data[271] = 8, 2
	version := "go1.28-20261102-RC00"
	data[288] = byte(len(version))
	copy(data[289:], version)
	info, err := Read(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if info.GoVersion != version {
		t.Fatalf("version=%q want=%q", info.GoVersion, version)
	}
}
