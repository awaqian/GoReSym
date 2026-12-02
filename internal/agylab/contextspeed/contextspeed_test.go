// SPDX-License-Identifier: MIT

package contextspeed

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pbTag(field int, wire int) []byte {
	return binary.AppendUvarint(nil, uint64(field<<3|wire))
}

func pbBytes(field int, val []byte) []byte {
	out := pbTag(field, 2)
	out = binary.AppendUvarint(out, uint64(len(val)))
	return append(out, val...)
}

func pbVarint(field int, val uint64) []byte {
	out := pbTag(field, 0)
	return binary.AppendUvarint(out, val)
}

func TestDecodeGenMetadataAndAggregate(t *testing.T) {
	var usage []byte
	usage = append(usage, pbBytes(1, []byte("gemini-4-neon-high"))...)
	usage = append(usage, pbVarint(2, 12000)...)
	usage = append(usage, pbVarint(3, 600)...)
	usage = append(usage, pbVarint(5, 8000)...)
	usage = append(usage, pbVarint(9, 200)...)

	var cw []byte
	cw = append(cw, pbVarint(1, 20000)...)
	cw = append(cw, pbVarint(4, 512000)...)
	cs := pbBytes(10, cw)

	var ttft []byte
	ttft = append(ttft, pbVarint(1, 1)...) // 1s

	var stream []byte
	stream = append(stream, pbVarint(1, 4)...) // 4s total => 3s decode => 200 t/s

	var chat []byte
	chat = append(chat, pbBytes(4, usage)...)
	chat = append(chat, pbBytes(9, cs)...)
	chat = append(chat, pbBytes(11, ttft)...)
	chat = append(chat, pbBytes(12, stream)...)

	gen := pbBytes(1, chat)
	tm, ok := decodeGenMetadata(gen, "conv-1")
	if !ok {
		t.Fatalf("decodeGenMetadata returned false")
	}
	if tm.Model != "gemini-4-neon-high" || tm.InputTokens != 12000 || tm.CacheReadTokens != 8000 || tm.OutputTokens != 600 {
		t.Fatalf("unexpected TurnMetric: %+v", tm)
	}
	if tm.DecodeTPS < 199 || tm.DecodeTPS > 201 {
		t.Fatalf("DecodeTPS = %v, want ~200", tm.DecodeTPS)
	}

	snap := &Snapshot{GeneratedAt: time.Now().UTC()}
	aggregateSessionTurns(snap, []TurnMetric{tm}, t.TempDir())
	if snap.ContextCap != 512000 || snap.CeilingSource != "session" {
		t.Fatalf("ceiling = %d (%s), want 512000 (session)", snap.ContextCap, snap.CeilingSource)
	}
	if snap.CacheHitRate < 0.39 || snap.CacheHitRate > 0.41 {
		t.Fatalf("CacheHitRate = %v, want 0.4", snap.CacheHitRate)
	}
	line := FormatStatusLine(snap, true, "en")
	if !strings.Contains(line, "200 t/s") || !strings.Contains(line, "hit 40%") {
		t.Fatalf("unexpected statusline: %q", line)
	}
}

func TestReadStdinAndTranscriptFallback(t *testing.T) {
	payload := `{"conversation_id":"abc-123","model":"gpt-5","context_window":{"used_percentage":50,"context_window_size":256000}}`
	stdin := ReadStdinWithTimeout(strings.NewReader(payload), false, 200*time.Millisecond)
	if stdin == nil || stdin.ConversationID != "abc-123" || stdin.ContextWindow.ContextWindowSize != 256000 {
		t.Fatalf("unexpected stdin parse: %+v", stdin)
	}

	dir := t.TempDir()
	tp := filepath.Join(dir, "transcript.jsonl")
	lines := strings.Join([]string{
		`{"type":"PLANNER_RESPONSE","created_at":"2026-12-02T10:00:00Z","model":"gemini-4-hydrogen","input_tokens":1000,"cache_read_tokens":500,"output_tokens":120}`,
		`{"type":"PLANNER_RESPONSE","created_at":"2026-12-02T10:00:04Z","model":"gemini-4-hydrogen","input_tokens":1200,"cache_read_tokens":800,"output_tokens":200}`,
	}, "\n") + "\n"
	if err := os.WriteFile(tp, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	turns, err := readTranscriptTurns(tp, "abc-123")
	if err != nil || len(turns) != 2 {
		t.Fatalf("readTranscriptTurns = %d, err=%v", len(turns), err)
	}
	if turns[1].DecodeTPS != 50 {
		t.Fatalf("effective DecodeTPS = %v, want 50", turns[1].DecodeTPS)
	}
	snap, err := Collect(context.Background(), dir, dir, "abc-123", stdin, time.Now().UTC())
	if err != nil || snap.ContextCap != 256000 {
		t.Fatalf("Collect = %+v, err=%v", snap, err)
	}
}

func TestCycleLimitAndInstallStatusLine(t *testing.T) {
	stateDir := t.TempDir()
	c1, err := CycleConfiguredLimit(stateDir)
	if err != nil || c1 != 512_000 {
		t.Fatalf("cycle 1 = %d, err=%v", c1, err)
	}
	c2, err := CycleConfiguredLimit(stateDir)
	if err != nil || c2 != 1_000_000 {
		t.Fatalf("cycle 2 = %d, err=%v", c2, err)
	}

	profile := t.TempDir()
	settingsPath := filepath.Join(profile, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"model":"gemini-4-neon-high"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath, err := InstallStatusLine(profile, "agylab statusline")
	if err != nil || outPath != settingsPath {
		t.Fatalf("InstallStatusLine = %q, err=%v", outPath, err)
	}
	raw, _ := os.ReadFile(settingsPath)
	if !strings.Contains(string(raw), `"gemini-4-neon-high"`) || !strings.Contains(string(raw), `"agylab statusline"`) {
		t.Fatalf("settings.json missing expected keys: %s", raw)
	}
}
