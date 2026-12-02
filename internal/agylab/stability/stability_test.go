// SPDX-License-Identifier: MIT

package stability

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestToolOrderingAndTTL(t *testing.T) {
	catPath := filepath.Join(t.TempDir(), CatalogFileName)
	now := time.Unix(1700000000, 0).UTC()
	ps := NewPromptStability(catPath)
	ps.nowFunc = func() time.Time { return now }

	// Turn 1: tools [b, a]
	req1 := map[string]any{
		"systemInstruction": map[string]any{
			"parts": []any{map[string]any{"text": "<identity>\nYou are AGY.\n\n# Task Context\nStep 1."}},
		},
		"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": "hi"}}}},
		"tools": []any{
			map[string]any{
				"functionDeclarations": []any{
					map[string]any{"name": "tool_b", "description": "B"},
					map[string]any{"name": "tool_a", "description": "A"},
				},
			},
		},
	}
	ap1, err := ps.Apply("cli:c1", req1, ApplyOptions{SessionID: "sess-1", DescribeUnavailable: true})
	if err != nil {
		t.Fatalf("Apply turn 1: %v", err)
	}
	decls1 := extractToolDecls(extractToolsSlice(ap1.Request["tools"]))
	if len(decls1) != 2 || decls1[0]["name"] != "tool_b" || decls1[1]["name"] != "tool_a" {
		t.Fatalf("unexpected decl order turn 1: %+v", decls1)
	}

	// Turn 2: only tool_a + new tool_c offered -> catalog freezes [tool_b, tool_a, tool_c] and marks tool_b unavailable!
	req2 := map[string]any{
		"systemInstruction": map[string]any{
			"parts": []any{map[string]any{"text": "<identity>\nYou are AGY.\n\n# Task Context\nStep 2."}},
		},
		"contents": []any{
			map[string]any{"role": "user", "parts": []any{map[string]any{"text": "hi"}}},
			map[string]any{"role": "model", "parts": []any{map[string]any{"text": "ok"}}},
		},
		"tools": []any{
			map[string]any{
				"functionDeclarations": []any{
					map[string]any{"name": "tool_a", "description": "A"},
					map[string]any{"name": "tool_c", "description": "C"},
				},
			},
		},
	}
	ap2, err := ps.Apply("cli:c1", req2, ApplyOptions{SessionID: "sess-1", DescribeUnavailable: true})
	if err != nil {
		t.Fatalf("Apply turn 2: %v", err)
	}
	decls2 := extractToolDecls(extractToolsSlice(ap2.Request["tools"]))
	if len(decls2) != 3 || decls2[0]["name"] != "tool_b" || decls2[1]["name"] != "tool_a" || decls2[2]["name"] != "tool_c" {
		t.Fatalf("unexpected decl order turn 2: %+v", decls2)
	}
	if len(ap2.HistoryUpdates) != 1 || !strings.Contains(ap2.HistoryUpdates[0].Text, "tool_b") {
		t.Fatalf("expected unavailable tool_b note in HistoryUpdates, got %+v", ap2.HistoryUpdates)
	}
	// Verify frozen opening systemInstruction
	shape1 := ComputePrefixShape(ap1.Request["systemInstruction"].(map[string]any), nil)
	shape2 := ComputePrefixShape(ap2.Request["systemInstruction"].(map[string]any), nil)
	if shape1.System != shape2.System {
		t.Fatalf("expected frozen opening system digest: %s != %s", shape1.System, shape2.System)
	}
	if info, err := os.Stat(catPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("catalog perm = %v, err=%v", info.Mode().Perm(), err)
	}

	// Advance 15 days -> tool_b expires on next request with only tool_a
	now = now.Add(15 * 24 * time.Hour)
	req3 := map[string]any{
		"tools": []any{
			map[string]any{"functionDeclarations": []any{map[string]any{"name": "tool_a", "description": "A"}}},
		},
	}
	ap3, err := ps.Apply("cli:c1", req3, ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply turn 3: %v", err)
	}
	decls3 := extractToolDecls(extractToolsSlice(ap3.Request["tools"]))
	if len(decls3) != 1 || decls3[0]["name"] != "tool_a" {
		t.Fatalf("expected expired tools pruned, got %+v", decls3)
	}
}
