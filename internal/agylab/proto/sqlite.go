// SPDX-License-Identifier: MIT

package proto

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ErrNoSQLite3 indicates the sqlite3 CLI binary is unavailable.
var ErrNoSQLite3 = errors.New("sqlite3 binary not found")

// CheckNonSymlinkRegular ensures path exists, is not a symlink, and is a regular file.
func CheckNonSymlinkRegular(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink path %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	return info, nil
}

// QuerySQLiteJSON runs a read-only SQLite query via `sqlite3 -json` using URI `?mode=ro`
// and `PRAGMA busy_timeout = 1000`. Returns nil slice on empty result.
func QuerySQLiteJSON(ctx context.Context, dbPath string, sqlQuery string) ([]map[string]any, error) {
	if _, err := CheckNonSymlinkRegular(dbPath); err != nil {
		return nil, err
	}
	sqliteBin, err := exec.LookPath("sqlite3")
	if err != nil {
		return nil, ErrNoSQLite3
	}
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, err
	}
	// Escape '?' and '#' in file URIs minimally while preserving slashes.
	escaped := strings.ReplaceAll(abs, "%", "%25")
	escaped = strings.ReplaceAll(escaped, "#", "%23")
	escaped = strings.ReplaceAll(escaped, "?", "%3f")
	uri := "file:" + escaped + "?mode=ro"

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}

	cmd := exec.CommandContext(ctx, sqliteBin, "-readonly", "-cmd", ".timeout 1000", "-json", uri)
	script := strings.TrimSpace(sqlQuery)
	if !strings.HasSuffix(script, ";") {
		script += ";"
	}
	script += "\n"
	cmd.Stdin = strings.NewReader(script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("sqlite3 query %s: %s", filepath.Base(dbPath), msg)
	}
	raw := bytes.TrimSpace(stdout.Bytes())
	if len(raw) == 0 {
		return nil, nil
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("decode sqlite3 json %s: %w", filepath.Base(dbPath), err)
	}
	return rows, nil
}

// DecodeHexBlob decodes a hex-encoded column value returned by SQLite `hex(col)`.
func DecodeHexBlob(v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok {
		return nil, nil
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	return hex.DecodeString(s)
}

// StringVal extracts a string column from a SQLite JSON row.
func StringVal(row map[string]any, key string) string {
	v, ok := row[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return fmt.Sprintf("%g", t)
	default:
		return fmt.Sprintf("%v", t)
	}
}

// Int64Val extracts an integer column from a SQLite JSON row.
func Int64Val(row map[string]any, key string) (int64, bool) {
	v, ok := row[key]
	if !ok || v == nil {
		return 0, false
	}
	switch t := v.(type) {
	case float64:
		return int64(t), true
	case int64:
		return t, true
	case int:
		return int64(t), true
	default:
		return 0, false
	}
}
