// SPDX-License-Identifier: MIT

package wire

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

func TestSchemaAndMessagesTranslation(t *testing.T) {
	schema := SchemaForOpenAI(map[string]any{
		"type":     "OBJECT",
		"minItems": "2",
		"properties": map[string]any{
			"path": map[string]any{"type": "STRING", "minLength": "1"},
		},
	}).(map[string]any)
	if schema["type"] != "object" {
		t.Fatalf("schema type = %v", schema["type"])
	}
	if schema["minItems"] != int64(2) {
		t.Fatalf("minItems = %T %v", schema["minItems"], schema["minItems"])
	}

	req := map[string]any{
		"systemInstruction": map[string]any{"parts": []any{map[string]any{"text": "You are helpful."}}},
		"contents": []any{
			map[string]any{"role": "user", "parts": []any{map[string]any{"text": "read main.go"}}},
			map[string]any{"role": "model", "parts": []any{
				map[string]any{"text": "thinking", "thought": true},
				map[string]any{"functionCall": map[string]any{"id": "c1", "name": "read_file", "args": map[string]any{"path": "main.go"}}},
			}},
			// AGY LS sends functionResponse inside role=model or user; MessagesFor must match pending call regardless.
			map[string]any{"role": "model", "parts": []any{
				map[string]any{"functionResponse": map[string]any{"id": "c1", "name": "read_file", "response": map[string]any{"ok": true}}},
			}},
		},
	}
	msgs, err := MessagesFor(req, nil, "user")
	if err != nil {
		t.Fatalf("MessagesFor: %v", err)
	}
	if len(msgs) != 4 || msgs[0]["role"] != "system" || msgs[2]["role"] != "assistant" || msgs[3]["role"] != "tool" {
		t.Fatalf("unexpected messages: %+v", msgs)
	}
	if msgs[2]["reasoning_content"] != "thinking" || msgs[3]["tool_call_id"] != "c1" {
		t.Fatalf("unexpected assistant/tool fields: %+v", msgs)
	}
}

func TestChatStreamingTranslationAndUnofferedScreening(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"gpt-demo","context_length":128000}]}`))
			return
		}
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		events := []string{
			`{"choices":[{"delta":{"reasoning_content":"hmm"}}]}`,
			`{"choices":[{"delta":{"content":"Hi "}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"forbidden_tool","arguments":"{\"x\":"}}]}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":50,"completion_tokens":10,"prompt_tokens_details":{"cached_tokens":40}}}`,
		}
		for _, e := range events {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", e)
		}
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()

	models, err := DiscoverModels(context.Background(), srv.Client(), srv.URL+"/v1", "k", false)
	if err != nil || len(models) != 1 || models[0].ID != "gpt-demo" {
		t.Fatalf("DiscoverModels = %+v, err=%v", models, err)
	}

	screener := NewReplyScreener(map[string]bool{"allowed_tool": true})
	var chunks []map[string]any
	res, err := Generate(context.Background(), srv.Client(), GenerateOptions{
		Connection: config.Connection{ID: "demo", BaseURL: srv.URL + "/v1", Model: "gpt-demo"},
		APIKey:     "test",
		Request:    map[string]any{"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": "hi"}}}}},
		OnChunk: func(chunk map[string]any) error {
			if screened := screener.Screen(chunk); screened != nil {
				chunks = append(chunks, screened)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if res.Usage["cachedContentTokenCount"] != int64(40) {
		t.Fatalf("unexpected usage: %+v", res.Usage)
	}
	if len(screener.Rejected) != 1 {
		t.Fatalf("expected 1 rejected unoffered tool call, got %d", len(screener.Rejected))
	}
	cont := screener.Continued(map[string]any{"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": "hi"}}}}})
	b, _ := json.Marshal(cont)
	if !strings.Contains(string(b), "forbidden_tool is not available") {
		t.Fatalf("unexpected continuation request: %s", b)
	}
	_ = chunks
}

func TestResponsesPayloadAndSignatureStore(t *testing.T) {
	dir := t.TempDir()
	ss := NewSignatureStore(filepath.Join(dir, "sigs.json"), filepath.Join(dir, "cli-sigs"))
	sig, err := encodeReasoningSignature(
		map[string]any{"type": "function_call", "call_id": "orig_call", "name": "read_file", "arguments": "{}"},
		[]map[string]any{{"type": "reasoning", "encrypted_content": "ENC123"}},
	)
	if err != nil {
		t.Fatalf("encodeReasoningSignature: %v", err)
	}
	sess := ss.Track("c1", "s1", true, nil)
	outParts := []map[string]any{{"functionCall": map[string]any{"id": "orig_call"}, "thoughtSignature": sig}}
	sess.Conceal(outParts)
	cliSig, _ := outParts[0]["thoughtSignature"].(string)
	if !strings.HasPrefix(cliSig, CLISignaturePrefix) {
		t.Fatalf("expected CLI signature prefix, got %q", cliSig)
	}

	req := map[string]any{
		"systemInstruction": map[string]any{"parts": []any{map[string]any{"text": "sys"}}},
		"contents": []any{
			map[string]any{"role": "user", "parts": []any{map[string]any{"text": "go"}}},
			map[string]any{"role": "model", "parts": []any{
				map[string]any{"functionCall": map[string]any{"id": "orig_call", "name": "read_file", "args": map[string]any{}}, "thoughtSignature": cliSig},
			}},
		},
	}
	ss.Track("c1", "s1", true, req["contents"])
	payload, err := BuildResponsesPayload(config.Connection{ID: "cg", Model: "gpt-5", Auth: "chatgpt"}, req, "high", CacheHints{Key: "k1"}, "fast")
	if err != nil {
		t.Fatalf("BuildResponsesPayload: %v", err)
	}
	if payload["service_tier"] != "priority" {
		t.Fatalf("service_tier = %v, want priority", payload["service_tier"])
	}
	pb, _ := json.Marshal(payload)
	if !strings.Contains(string(pb), `"role":"developer"`) || !strings.Contains(string(pb), `"ENC123"`) {
		t.Fatalf("Responses payload missing developer role or replayed encrypted_content: %s", pb)
	}
}
