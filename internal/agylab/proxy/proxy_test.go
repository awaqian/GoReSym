// SPDX-License-Identifier: MIT

package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mandiant/GoReSym/internal/agylab/config"
	"github.com/mandiant/GoReSym/internal/agylab/inventory"
)

func TestLocalRuntimeEndToEndWithMockOpenAI(t *testing.T) {
	stateDir := t.TempDir()
	openAISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"PONG\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":1}}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer openAISrv.Close()

	t.Setenv("TEST_DEMO_KEY", "dummy-local-key")
	prov := &EnvTokenProvider{
		Conns: []config.Connection{{
			ID:        "demo",
			Model:     "gpt-4o",
			BaseURL:   openAISrv.URL + "/v1",
			APIKeyEnv: "TEST_DEMO_KEY",
		}},
	}
	rt, err := StartLocalRuntime(stateDir, prov)
	if err != nil {
		t.Fatalf("StartLocalRuntime: %v", err)
	}
	defer rt.Close()

	// Unauthorized request must fail
	reqUnauth, _ := http.NewRequest(http.MethodGet, rt.URL+"/models", nil)
	respUnauth, err := http.DefaultClient.Do(reqUnauth)
	if err != nil || respUnauth.StatusCode != 401 {
		t.Fatalf("expected 401 without key, got %v err=%v", respUnauth, err)
	}

	// Valid /models
	reqModels, _ := http.NewRequest(http.MethodGet, rt.URL+"/models", nil)
	reqModels.Header.Set("x-goog-api-key", rt.AccessKey)
	respModels, err := http.DefaultClient.Do(reqModels)
	if err != nil || respModels.StatusCode != 200 {
		t.Fatalf("/models failed: %v err=%v", respModels, err)
	}
	_ = respModels.Body.Close()

	// Valid :streamGenerateContent
	body := `{"contents":[{"role":"user","parts":[{"text":"ping"}]}]}`
	reqGen, _ := http.NewRequest(http.MethodPost, rt.URL+"/v1beta/models/agy-ext-demo:streamGenerateContent", strings.NewReader(body))
	reqGen.Header.Set("x-goog-api-key", rt.AccessKey)
	reqGen.Header.Set("Content-Type", "application/json")
	respGen, err := http.DefaultClient.Do(reqGen)
	if err != nil {
		t.Fatalf("streamGenerateContent: %v", err)
	}
	raw, _ := io.ReadAll(respGen.Body)
	_ = respGen.Body.Close()
	if respGen.StatusCode != 200 || !strings.Contains(string(raw), `"PONG"`) {
		t.Fatalf("unexpected stream response (%d): %s", respGen.StatusCode, raw)
	}
	_ = rt.Close()

	exp, err := inventory.ExportRuns(stateDir, "", false)
	if err != nil || !strings.Contains(string(exp), `"agy-ext-demo"`) {
		t.Fatalf("inventory missing external call: err=%v out=%s", err, exp)
	}
}

func TestCloudProxyCatalogueExperimentsAndExternal(t *testing.T) {
	stateDir := t.TempDir()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case cataloguePath:
			_, _ = w.Write([]byte(`{"models":{"gemini-4":{"model":"MODEL_PLACEHOLDER_M1200"}},"agentModelSorts":[{"groups":[{"modelIds":["gemini-4"]}]}]}`))
		case experimentsPath:
			_, _ = w.Write([]byte(`{"experiments":[{"name":"use-aicode-mendel","boolValue":true},{"name":"orchestrator-model-roles","stringValue":"{\"orchestrators\":[\"gemini-4\"],\"executors\":[\"gemini-4\"]}"}]}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer upstream.Close()

	openAISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"CLOUD-OK\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer openAISrv.Close()

	prov := &EnvTokenProvider{
		Conns: []config.Connection{{
			ID:      "ext1",
			Model:   "gpt-4o",
			BaseURL: openAISrv.URL + "/v1",
		}},
	}
	cp, err := StartCloudProxy(stateDir, upstream.URL, prov)
	if err != nil {
		t.Fatalf("StartCloudProxy: %v", err)
	}
	defer cp.Close()

	// Origin rejection
	reqOrigin, _ := http.NewRequest(http.MethodPost, cp.URL+cataloguePath, bytes.NewBufferString(`{}`))
	reqOrigin.Header.Set("Origin", "https://evil.example")
	respOrigin, _ := http.DefaultClient.Do(reqOrigin)
	if respOrigin.StatusCode != 403 {
		t.Fatalf("expected 403 on Origin header, got %d", respOrigin.StatusCode)
	}

	// Catalogue injection avoids reserved M1200 -> assigns M1201
	respCat, err := http.Post(cp.URL+cataloguePath, "application/json", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatalf("catalogue post: %v", err)
	}
	var catDoc map[string]any
	_ = json.NewDecoder(respCat.Body).Decode(&catDoc)
	_ = respCat.Body.Close()
	modelsMap, _ := catDoc["models"].(map[string]any)
	extEntry, _ := modelsMap["agy-ext-ext1"].(map[string]any)
	if extEntry["model"] != "MODEL_PLACEHOLDER_M1201" {
		t.Fatalf("unexpected injected slot: %+v", extEntry)
	}

	// Experiments rewrite
	respExp, _ := http.Post(cp.URL+experimentsPath, "application/json", bytes.NewBufferString(`{}`))
	expBytes, _ := io.ReadAll(respExp.Body)
	_ = respExp.Body.Close()
	if strings.Contains(string(expBytes), `"boolValue":true`) || !strings.Contains(string(expBytes), `agy-ext-ext1`) {
		t.Fatalf("experiments rewrite failed: %s", expBytes)
	}

	// External generation via CloudProxy
	genBody := `{"model":"agy-ext-ext1","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}`
	respGen, _ := http.Post(cp.URL+generatePath, "application/json", bytes.NewBufferString(genBody))
	genOut, _ := io.ReadAll(respGen.Body)
	_ = respGen.Body.Close()
	if !strings.Contains(string(genOut), `{"response":`) || !strings.Contains(string(genOut), `CLOUD-OK`) {
		t.Fatalf("unexpected CloudProxy SSE: %s", genOut)
	}
}
