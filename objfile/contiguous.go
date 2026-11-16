/*Copyright (C) 2022 Mandiant, Inc. All Rights Reserved.*/
package objfile

import (
	"encoding/binary"
	"fmt"

	"github.com/elliotchance/orderedmap"
)

// descriptorSize mirrors internal/abi.Type.DescriptorSize in Go 1.27+.
// Only the descriptor itself, its uncommon data and its trailing arrays are
// contiguous; names and referenced type descriptors live elsewhere.
func (e *Entry) descriptorSize(address uint64, is64bit, littleendian bool) (uint64, error) {
	p := uint64(4)
	base := uint64(32)
	if is64bit {
		p, base = 8, 48
	}
	data, err := e.raw.read_memory(address, base)
	if err != nil || uint64(len(data)) < base {
		return 0, fmt.Errorf("short type descriptor at %#x", address)
	}
	flags, kind := data[2*p+4], Kind(data[2*p+7])
	var extra uint64
	switch kind {
	case Array:
		base += 3 * p
	case Chan:
		base += 2 * p
	case Pointer, Slice:
		base += p
	case Map:
		// Key, Elem, Group, Hasher, GroupSize, KeysOff, KeyStride,
		// ElemsOff, ElemStride, ElemOff, Flags and pointer alignment.
		base += 11 * p
	case Func:
		counts, err := e.raw.read_memory(address+base, 4)
		if err != nil || len(counts) < 4 {
			return 0, fmt.Errorf("short function type")
		}
		var bo binary.ByteOrder = binary.LittleEndian
		if !littleendian {
			bo = binary.BigEndian
		}
		extra = uint64(bo.Uint16(counts)) + uint64(bo.Uint16(counts[2:])&0x7fff)
		extra *= p
		base += p
	case Interface, Struct:
		length, err := e.ReadPointerSizeMem(address+base+2*p, is64bit, littleendian)
		if err != nil {
			return 0, err
		}
		if length > 1<<20 {
			return 0, fmt.Errorf("type trailing array too large")
		}
		if kind == Interface {
			extra = length * 8
		} else {
			extra = length * 3 * p
		}
		base += 4 * p
	case Bool, Int, Int8, Int16, Int32, Int64, Uint, Uint8, Uint16, Uint32, Uint64, Uintptr,
		Float32, Float64, Complex64, Complex128, String, UnsafePointer:
	default:
		return 0, fmt.Errorf("invalid type kind %d at %#x", kind, address)
	}
	if flags&byte(tflagUncommon) != 0 {
		u, err := e.raw.read_memory(address+base, 16)
		if err != nil || len(u) < 16 {
			return 0, fmt.Errorf("short uncommon type")
		}
		var bo binary.ByteOrder = binary.LittleEndian
		if !littleendian {
			bo = binary.BigEndian
		}
		extra += 16 + uint64(bo.Uint16(u[4:]))*16
	}
	return base + extra, nil
}

func (e *Entry) parseContiguousTypes(version string, md *ModuleData, is64bit, littleendian bool) ([]Type, error) {
	p := uint64(4)
	if is64bit {
		p = 8
	}
	if md.TypeDescriptorLen < p || md.Types+md.TypeDescriptorLen < md.Types || md.Types+md.TypeDescriptorLen > md.ETypes {
		return nil, fmt.Errorf("invalid contiguous type region")
	}
	end := md.Types + md.TypeDescriptorLen
	parsed := orderedmap.NewOrderedMap()
	for address := md.Types + p; address < end; {
		address = (address + p - 1) &^ (p - 1)
		if address >= end {
			break
		}
		size, err := e.descriptorSize(address, is64bit, littleendian)
		if err != nil {
			return nil, err
		}
		if size == 0 || size > end-address {
			return nil, fmt.Errorf("type descriptor exceeds region at %#x", address)
		}
		parsed, err = e.ParseType_impl(version, md, address, is64bit, littleendian, parsed)
		if err != nil {
			return nil, fmt.Errorf("type at %#x: %w", address, err)
		}
		address += size
	}
	var types []Type
	for el := parsed.Front(); el != nil; el = el.Next() {
		types = append(types, el.Value.(Type))
	}
	return types, nil
}

func (e *Entry) parseContiguousITabs(version string, md *ModuleData, is64bit, littleendian bool) ([]Type, error) {
	p, base := uint64(4), uint64(16)
	if is64bit {
		p, base = 8, 32
	}
	start := md.Types + md.ITabOffset
	end := start + md.ITabSize
	if start < md.Types || end < start || end > md.ETypes {
		return nil, fmt.Errorf("invalid contiguous itab region")
	}
	var types []Type
	parsed := orderedmap.NewOrderedMap()
	for address := start; address < end; {
		inter, err := e.ReadPointerSizeMem(address, is64bit, littleendian)
		if err != nil {
			return nil, err
		}
		impl, err := e.ReadPointerSizeMem(address+p, is64bit, littleendian)
		if err != nil {
			return nil, err
		}
		layout := getRtypeLayout(version)
		interBase := uint64(layout.BaseSize32)
		if is64bit {
			interBase = uint64(layout.BaseSize64)
		}
		count, err := e.ReadPointerSizeMem(inter+interBase+2*p, is64bit, littleendian)
		if err != nil || count == 0 || count > 1<<20 {
			return nil, fmt.Errorf("invalid itab method count at %#x", address)
		}
		size := base + (count-1)*p
		if size > end-address {
			return nil, fmt.Errorf("itab exceeds region at %#x", address)
		}
		parsed, err = e.ParseType_impl(version, md, inter, is64bit, littleendian, parsed)
		if err != nil {
			return nil, err
		}
		parsed, err = e.ParseType_impl(version, md, impl, is64bit, littleendian, parsed)
		if err != nil {
			return nil, err
		}
		a, aok := parsed.Get(inter)
		b, bok := parsed.Get(impl)
		if aok && bok {
			types = append(types, Type{VA: address, Str: fmt.Sprintf("interface_%s_impl_%s", a.(Type).Str, b.(Type).Str), Kind: Interface.String()})
		}
		address += size
	}
	for el := parsed.Front(); el != nil; el = el.Next() {
		types = append(types, el.Value.(Type))
	}
	return types, nil
}
