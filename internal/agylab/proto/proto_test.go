// SPDX-License-Identifier: MIT

package proto

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func appendTag(b []byte, field int, wire WireType) []byte {
	return binary.AppendUvarint(b, uint64(field<<3)|uint64(wire))
}

func appendBytesField(b []byte, field int, val []byte) []byte {
	b = appendTag(b, field, WireBytes)
	b = binary.AppendUvarint(b, uint64(len(val)))
	return append(b, val...)
}

func appendVarintField(b []byte, field int, val uint64) []byte {
	b = appendTag(b, field, WireVarint)
	return binary.AppendUvarint(b, val)
}

func TestReadFieldsAndTimestamps(t *testing.T) {
	var ts []byte
	ts = appendVarintField(ts, 1, 1700000000)
	ts = appendVarintField(ts, 2, 250_000_000)

	var msg []byte
	msg = appendBytesField(msg, 1, []byte("hello"))
	msg = appendVarintField(msg, 2, 42)
	msg = appendBytesField(msg, 8, ts)

	fields, err := ReadFields(msg)
	if err != nil {
		t.Fatalf("ReadFields: %v", err)
	}
	if got := FieldText(fields, 1); got != "hello" {
		t.Fatalf("FieldText(1) = %q, want hello", got)
	}
	if v, ok := LastVarint(fields, 2); !ok || v != 42 {
		t.Fatalf("LastVarint(2) = %d,%v, want 42,true", v, ok)
	}
	rawTS, ok := LastBytes(fields, 8)
	if !ok {
		t.Fatalf("missing timestamp field 8")
	}
	parsedTS, ok, err := DecodeTimestamp(rawTS)
	if err != nil || !ok {
		t.Fatalf("DecodeTimestamp: ok=%v err=%v", ok, err)
	}
	want := time.Unix(1700000000, 250_000_000).UTC()
	if !parsedTS.Equal(want) {
		t.Fatalf("timestamp = %v, want %v", parsedTS, want)
	}
}

func TestDecodeDurationAndMapEntry(t *testing.T) {
	var dur []byte
	dur = appendVarintField(dur, 1, 1)
	dur = appendVarintField(dur, 2, 500_000_000)
	sec, ok, err := DecodeDuration(dur)
	if err != nil || !ok || sec != 1.5 {
		t.Fatalf("DecodeDuration = %v,%v,%v want 1.5,true,nil", sec, ok, err)
	}

	var entry []byte
	entry = appendBytesField(entry, 1, []byte("model_enum"))
	entry = appendBytesField(entry, 2, []byte("MODEL_PLACEHOLDER_M1200"))
	k, v, err := DecodeMapEntry(entry)
	if err != nil || k != "model_enum" || v != "MODEL_PLACEHOLDER_M1200" {
		t.Fatalf("DecodeMapEntry = %q,%q,%v", k, v, err)
	}
}

func TestQuerySQLiteJSONAndHexBlob(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 not available")
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "test.db")
	cmd := exec.Command("sqlite3", db, "CREATE TABLE t (id INTEGER PRIMARY KEY, payload BLOB); INSERT INTO t VALUES (1, X'0102AABB');")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("init sqlite: %v: %s", err, out)
	}
	rows, err := QuerySQLiteJSON(context.Background(), db, "SELECT id, hex(payload) AS payload_hex FROM t;")
	if err != nil {
		t.Fatalf("QuerySQLiteJSON: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	blob, err := DecodeHexBlob(rows[0]["payload_hex"])
	if err != nil {
		t.Fatalf("DecodeHexBlob: %v", err)
	}
	if string(blob) != string([]byte{0x01, 0x02, 0xaa, 0xbb}) {
		t.Fatalf("blob = %x, want 0102aabb", blob)
	}
	// Symlink refusal check
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(db, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := QuerySQLiteJSON(context.Background(), link, "SELECT 1;"); err == nil {
		t.Fatalf("expected symlink refusal")
	}
}
