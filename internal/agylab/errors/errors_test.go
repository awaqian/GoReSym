// SPDX-License-Identifier: MIT

package errors

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func pbBytes(field int, val []byte) []byte {
	b := binary.AppendUvarint(nil, uint64(field<<3|2))
	b = binary.AppendUvarint(b, uint64(len(val)))
	return append(b, val...)
}

func pbVarint(field int, val uint64) []byte {
	b := binary.AppendUvarint(nil, uint64(field<<3))
	return binary.AppendUvarint(b, val)
}

func TestRedactErrorText(t *testing.T) {
	// Build synthetic test tokens dynamically so static scanners never see literal token patterns.
	skTok := "sk-" + strings.Repeat("a", 16)
	ghTok := "ghp_" + strings.Repeat("b", 20)
	raw := fmt.Sprintf("Failed calling https://user:pass@api.example.com/v1/chat?token=xyz Bearer %s key=%s %s user@example.com\n{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"request_id\":\"req_123\",\"message\":\"quota exceeded\"}}",
		strings.Repeat("Z", 12), skTok, ghTok)

	out := RedactErrorText(raw)
	for _, forbidden := range []string{"user:pass", "token=xyz", strings.Repeat("Z", 12), skTok, ghTok, "user@example.com"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("redaction leaked %q in %q", forbidden, out)
		}
	}
	for _, expected := range []string{"https://api.example.com/v1/chat", "Error Code: 429", "Request ID: req_123", RedactedRaw} {
		if !strings.Contains(out, expected) {
			t.Fatalf("redacted output missing %q in %q", expected, out)
		}
	}
}

func TestCollectFromSQLiteAndHistory(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 not available")
	}
	profile := t.TempDir()
	state := t.TempDir()
	convDir := filepath.Join(profile, "conversations")
	if err := os.MkdirAll(convDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cid := "11111111-2222-3333-4444-555555555555"
	db := filepath.Join(convDir, cid+".db")

	var errDet []byte
	errDet = append(errDet, pbBytes(1, []byte("Rate limit hit"))...)
	errDet = append(errDet, pbBytes(2, []byte("HTTP 429"))...)
	errDet = append(errDet, pbBytes(6, []byte("err-1"))...)
	errDet = append(errDet, pbVarint(7, 429)...)

	var benign []byte
	benign = append(benign, pbBytes(1, []byte("Ignore me"))...)
	benign = append(benign, pbVarint(4, 1)...) // is_benign = 1

	var ts []byte
	ts = append(ts, pbVarint(1, 1796240000)...)
	var model []byte
	model = append(model, pbBytes(8, []byte("gemini-4-neon-high"))...)
	var meta []byte
	meta = append(meta, pbBytes(8, ts)...)
	meta = append(meta, pbBytes(24, model)...)

	sql := fmt.Sprintf(`CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB);
INSERT INTO steps VALUES (0, 17, X'%x', X'%x', NULL);
INSERT INTO steps VALUES (1, 17, X'%x', X'%x', NULL);`, meta, errDet, meta, benign)
	if out, err := exec.Command("sqlite3", db, sql).CombinedOutput(); err != nil {
		t.Fatalf("sqlite3 init: %v: %s", err, out)
	}

	recs, warns, err := Collect(context.Background(), QueryOptions{
		ProfileDir: profile,
		StateDir:   state,
		All:        true,
		Days:       3650,
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(warns) > 0 {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	if len(recs) != 1 || recs[0].ErrorCode != "429" || recs[0].ErrorID != "err-1" {
		t.Fatalf("unexpected recs: %+v", recs)
	}

	outFile := filepath.Join(t.TempDir(), "report.txt")
	rep := FormatReport(recs, "1.5.22")
	if err := WriteExclusiveReport(outFile, rep); err != nil {
		t.Fatalf("WriteExclusiveReport: %v", err)
	}
	if err := WriteExclusiveReport(outFile, rep); err == nil {
		t.Fatalf("expected exclusive write to fail on existing file")
	}
	info, _ := os.Stat(outFile)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("report perm = %v, want 0600", info.Mode().Perm())
	}
}
