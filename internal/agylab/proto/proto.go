// SPDX-License-Identifier: MIT

// Package proto provides a lightweight, dependency-free protobuf wire decoder
// and read-only SQLite helper for Antigravity CLI conversation databases.
package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"
	"unicode/utf8"
)

// WireType represents a protobuf wire format type.
type WireType uint8

const (
	WireVarint  WireType = 0
	WireFixed64 WireType = 1
	WireBytes   WireType = 2
	WireFixed32 WireType = 5
)

// Field holds a single decoded protobuf field value.
type Field struct {
	Number int
	Wire   WireType
	Varint uint64
	Bytes  []byte
	Fixed  uint64
}

// ReadFields decodes top-level protobuf wire fields preserving repeated entries.
func ReadFields(data []byte) ([]Field, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var fields []Field
	off := 0
	for off < len(data) {
		tag, n := binary.Uvarint(data[off:])
		if n <= 0 {
			return nil, errors.New("invalid protobuf tag varint")
		}
		off += n
		fieldNo := int(tag >> 3)
		wire := WireType(tag & 0x7)
		if fieldNo <= 0 || fieldNo > 0x1fffffff {
			return nil, fmt.Errorf("invalid protobuf field number %d", fieldNo)
		}
		switch wire {
		case WireVarint:
			val, vn := binary.Uvarint(data[off:])
			if vn <= 0 {
				return nil, fmt.Errorf("invalid varint for field %d", fieldNo)
			}
			off += vn
			fields = append(fields, Field{Number: fieldNo, Wire: wire, Varint: val})
		case WireBytes:
			size, sn := binary.Uvarint(data[off:])
			if sn <= 0 {
				return nil, fmt.Errorf("invalid length varint for field %d", fieldNo)
			}
			off += sn
			if size > uint64(len(data)-off) {
				return nil, fmt.Errorf("truncated bytes field %d", fieldNo)
			}
			end := off + int(size)
			buf := make([]byte, int(size))
			copy(buf, data[off:end])
			off = end
			fields = append(fields, Field{Number: fieldNo, Wire: wire, Bytes: buf})
		case WireFixed64:
			if off+8 > len(data) {
				return nil, fmt.Errorf("truncated fixed64 field %d", fieldNo)
			}
			val := binary.LittleEndian.Uint64(data[off : off+8])
			off += 8
			fields = append(fields, Field{Number: fieldNo, Wire: wire, Fixed: val})
		case WireFixed32:
			if off+4 > len(data) {
				return nil, fmt.Errorf("truncated fixed32 field %d", fieldNo)
			}
			val := uint64(binary.LittleEndian.Uint32(data[off : off+4]))
			off += 4
			fields = append(fields, Field{Number: fieldNo, Wire: wire, Fixed: val})
		default:
			return nil, fmt.Errorf("unsupported protobuf wire type %d", wire)
		}
	}
	return fields, nil
}

// LastBytes returns the last length-delimited byte slice for fieldNo.
func LastBytes(fields []Field, fieldNo int) ([]byte, bool) {
	for i := len(fields) - 1; i >= 0; i-- {
		if fields[i].Number == fieldNo && fields[i].Wire == WireBytes {
			return fields[i].Bytes, true
		}
	}
	return nil, false
}

// LastVarint returns the last varint value for fieldNo.
func LastVarint(fields []Field, fieldNo int) (uint64, bool) {
	for i := len(fields) - 1; i >= 0; i-- {
		if fields[i].Number == fieldNo && fields[i].Wire == WireVarint {
			return fields[i].Varint, true
		}
	}
	return 0, false
}

// FieldText returns the UTF-8 string value of the last bytes field for fieldNo.
func FieldText(fields []Field, fieldNo int) string {
	b, ok := LastBytes(fields, fieldNo)
	if !ok || len(b) == 0 {
		return ""
	}
	if utf8.Valid(b) {
		return string(b)
	}
	return string([]rune(string(b)))
}

// DecodeTimestamp decodes google.protobuf.Timestamp (seconds=1, nanos=2).
func DecodeTimestamp(data []byte) (time.Time, bool, error) {
	if len(data) == 0 {
		return time.Time{}, false, nil
	}
	fields, err := ReadFields(data)
	if err != nil {
		return time.Time{}, false, err
	}
	secRaw, hasSec := LastVarint(fields, 1)
	nanosRaw, hasNanos := LastVarint(fields, 2)
	if !hasSec && !hasNanos {
		return time.Time{}, false, nil
	}
	sec := int64(secRaw)
	nanos := int64(int32(nanosRaw))
	if nanos <= -1_000_000_000 || nanos >= 1_000_000_000 {
		return time.Time{}, false, fmt.Errorf("timestamp nanos out of range: %d", nanos)
	}
	return time.Unix(sec, nanos).UTC(), true, nil
}

// DecodeDuration decodes google.protobuf.Duration (seconds=1, nanos=2) as seconds.
func DecodeDuration(data []byte) (float64, bool, error) {
	if len(data) == 0 {
		return 0, false, nil
	}
	fields, err := ReadFields(data)
	if err != nil {
		return 0, false, err
	}
	secRaw, hasSec := LastVarint(fields, 1)
	nanosRaw, hasNanos := LastVarint(fields, 2)
	if !hasSec && !hasNanos {
		return 0, false, nil
	}
	sec := float64(int64(secRaw)) + float64(int64(int32(nanosRaw)))/1e9
	if math.IsNaN(sec) || math.IsInf(sec, 0) || sec < 0 {
		return 0, false, nil
	}
	return sec, true, nil
}

// DecodeMapEntry decodes a protobuf map<string, string> entry (key=1, value=2).
func DecodeMapEntry(data []byte) (string, string, error) {
	fields, err := ReadFields(data)
	if err != nil {
		return "", "", err
	}
	return FieldText(fields, 1), FieldText(fields, 2), nil
}
