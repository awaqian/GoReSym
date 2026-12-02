// SPDX-License-Identifier: MIT

package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mandiant/GoReSym/internal/agylab/stability"
)

func TestInventoryRedactionAndExport(t *testing.T) {
	stateDir := t.TempDir()
	rec := NewRecorder(stateDir, "local")

	reqBody := map[string]any{
		"request": map[string]any{
			"contents": []any{
				map[string]any{
					"role": "user",
					"parts": []any{
						map[string]any{"text": "TOP_SECRET_PROMPT_DO_NOT_RECORD"},
						map[string]any{
							"functionResponse": map[string]any{
								"name":     "read_file",
								"response": map[string]any{"secretKey": "SENSITIVE_CONTENT"},
							},
						},
					},
				},
			},
			"tools": []any{
				map[string]any{"functionDeclarations": []any{map[string]any{"name": "read_file"}}},
			},
		},
	}

	rec.Record("POST", "/v1internal:streamGenerateContent?alt=sse", "agy-ext-demo", "200")
	rec.SampleRequest("POST", "/v1internal:streamGenerateContent?alt=sse", reqBody)
	rec.RecordOutline("/agy-lab-external/v1beta/models/agy-ext-demo:streamGenerateContent", reqBody["request"].(map[string]any)["contents"])
	rec.RecordExternalCall(
		"/agy-lab-external/v1beta/models/agy-ext-demo:streamGenerateContent",
		"agy-ext-demo",
		CallDetail{Session: "abcd1234", UserTurns: 1, PromptTokens: 100, CachedTokens: 80},
		stability.PrefixShape{
			System:         "sys1234567890abc",
			Tools:          "tol1234567890abc",
			SystemSections: []stability.SectionShape{{Hash: "11223344", Length: 42, Label: "<identity>"}},
			ToolList:       []stability.ToolShape{{Name: "read_file", Hash: "aabbccdd"}},
		},
	)
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	out, err := ExportRuns(stateDir, "", false)
	if err != nil {
		t.Fatalf("ExportRuns: %v", err)
	}
	s := string(out)
	if strings.Contains(s, "TOP_SECRET_PROMPT_DO_NOT_RECORD") || strings.Contains(s, "SENSITIVE_CONTENT") {
		t.Fatalf("inventory leaked raw prompt or functionResponse text: %s", s)
	}
	if !strings.Contains(s, `"read_file"`) || !strings.Contains(s, `"hitRate": 0.4444444444444444`) && !strings.Contains(s, `"cachedTokens": 80`) {
		t.Fatalf("inventory missing expected tool/cache metrics: %s", s)
	}
	// Ensure valid JSON
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("invalid exported JSON: %v", err)
	}
	info, err := os.Stat(filepath.Join(rec.RunDir(), InventoryFileName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("inventory file mode = %v, err=%v", info.Mode().Perm(), err)
	}
}
