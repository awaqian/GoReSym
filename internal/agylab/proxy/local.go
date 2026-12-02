// SPDX-License-Identifier: MIT

package proxy

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mandiant/GoReSym/internal/agylab/inventory"
	"github.com/mandiant/GoReSym/internal/agylab/stability"
	"github.com/mandiant/GoReSym/internal/agylab/wire"
)

const maxRequestBodyBytes = 64 * 1024 * 1024

var (
	cliStreamPathRe = regexp.MustCompile(`^/v1beta/models/(?:(?:127\.0\.0\.1|localhost)(?::\d+)?/models/)?(agy-ext-[a-z0-9-]+):(streamGenerateContent|generateContent)$`)
	sysConvIDRe     = regexp.MustCompile(`(?m)^Conversation ID:\s*([0-9a-fA-F-]{8,})`)
)

// LocalRuntime serves the loopback Gemini REST proxy for `agy-lab` local mode.
type LocalRuntime struct {
	Port       int
	URL        string
	AccessKey  string
	Provider   TokenProvider
	Stability  *stability.PromptStability
	Signatures *wire.SignatureStore
	Inventory  *inventory.Recorder
	listener   net.Listener
	server     *http.Server
}

// StartLocalRuntime binds 127.0.0.1:0 with a random 32-byte hex capability key.
func StartLocalRuntime(stateDir string, provider TokenProvider) (*LocalRuntime, error) {
	var keyBytes [32]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		return nil, err
	}
	accessKey := hex.EncodeToString(keyBytes[:])
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	rt := &LocalRuntime{
		Port:       tcpAddr.Port,
		URL:        fmt.Sprintf("http://127.0.0.1:%d", tcpAddr.Port),
		AccessKey:  accessKey,
		Provider:   provider,
		Stability:  stability.NewPromptStability(filepath.Join(stateDir, stability.CatalogFileName)),
		Signatures: wire.NewSignatureStore("", filepath.Join(stateDir, "signatures")),
		Inventory:  inventory.NewRecorder(stateDir, "local"),
		listener:   ln,
	}
	rt.server = &http.Server{
		Handler: http.HandlerFunc(rt.serveHTTP),
	}
	go func() {
		_ = rt.server.Serve(ln)
	}()
	return rt, nil
}

// Close shuts down the local HTTP server and closes the inventory recorder.
func (rt *LocalRuntime) Close() error {
	var err error
	if rt.server != nil {
		err = rt.server.Close()
	}
	if rt.Inventory != nil {
		_ = rt.Inventory.Close()
	}
	return err
}

// BuildSettingsJSON creates the temporary settings.json payload consumed by `agy --settings`.
// `agy 1.5.22` accepts `{"modelProvider":"gemini","customModelsConfig":{"customModels":{...}}}`.
func (rt *LocalRuntime) BuildSettingsJSON() ([]byte, error) {
	customModels := map[string]any{}
	for _, c := range rt.Provider.ListConnections() {
		for _, v := range VariantsFor(c) {
			customModels[v.ID] = map[string]any{
				"modelName": fmt.Sprintf("gemini-api://127.0.0.1:%d/models/%s", rt.Port, v.ID),
				"label":     v.Label,
				"maxTokens": v.ContextTokens,
			}
		}
	}
	doc := map[string]any{
		"modelProvider": "gemini",
		"customModelsConfig": map[string]any{
			"customModels": customModels,
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func (rt *LocalRuntime) serveHTTP(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		writeJSONError(w, http.StatusUnauthorized, "CLI access denied (non-loopback)")
		return
	}
	if r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" {
		writeJSONError(w, http.StatusUnauthorized, "CLI access denied (unexpected auth header)")
		return
	}
	gotKey := r.Header.Get("x-goog-api-key")
	if gotKey == "" {
		gotKey = r.URL.Query().Get("key")
	}
	if subtle.ConstantTimeCompare([]byte(gotKey), []byte(rt.AccessKey)) != 1 {
		writeJSONError(w, http.StatusUnauthorized, "CLI access denied (invalid capability key)")
		return
	}

	if r.Method == http.MethodGet && r.URL.Path == "/models" {
		var models []ModelVariant
		for _, c := range rt.Provider.ListConnections() {
			models = append(models, VariantsFor(c)...)
		}
		if rt.Inventory != nil {
			rt.Inventory.Record(r.Method, "/models", "", "200")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"models": models})
		return
	}

	m := cliStreamPathRe.FindStringSubmatch(r.URL.Path)
	if r.Method != http.MethodPost || len(m) != 3 {
		writeJSONError(w, http.StatusNotFound, "Unknown CLI model or request")
		return
	}
	modelID, action := m[1], m[2]
	if _, _, ok := ResolveVariant(modelID, rt.Provider.ListConnections()); !ok {
		writeJSONError(w, http.StatusNotFound, "Unknown CLI model: "+modelID)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil || len(body) > maxRequestBodyBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "Request body exceeds proxy limit")
		return
	}
	var genReq map[string]any
	if err := json.Unmarshal(body, &genReq); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON request")
		return
	}
	decodeCLISignatures(genReq)
	cacheSessionID := extractCacheSessionID(genReq["systemInstruction"])
	delete(genReq, "sessionId")

	invURL := fmt.Sprintf("/agy-lab-external/v1beta/models/%s:%s", modelID, action)
	if rt.Inventory != nil {
		rt.Inventory.RecordOutline(invURL, genReq["contents"])
	}

	flusher, _ := w.(http.Flusher)
	headersSent := false
	var collected []map[string]any

	failed, errMsg := executeExternalRoute(
		r.Context(),
		rt.Provider,
		rt.Signatures,
		rt.Stability,
		rt.Inventory,
		modelID,
		genReq,
		invURL,
		true,
		cacheSessionID,
		func(payload any) error {
			chunk, _ := payload.(map[string]any)
			encodeCLISignatures(chunk)
			if action == "generateContent" {
				if chunk != nil {
					collected = append(collected, chunk)
				}
				return nil
			}
			if !headersSent {
				headersSent = true
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				w.Header().Set("Cache-Control", "no-cache")
				w.WriteHeader(http.StatusOK)
			}
			b, err := json.Marshal(chunk)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "data: %s\r\n\r\n", b); err != nil {
				return err
			}
			if flusher != nil {
				flusher.Flush()
			}
			return nil
		},
	)

	status := "200"
	if failed {
		status = "400"
		if !headersSent {
			writeJSONError(w, http.StatusBadRequest, errMsg)
		}
	} else if action == "generateContent" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if len(collected) > 0 {
			_ = json.NewEncoder(w).Encode(mergeUnaryChunks(collected))
		} else {
			_, _ = w.Write([]byte(`{}`))
		}
	}
	if rt.Inventory != nil {
		rt.Inventory.Record(r.Method, invURL, modelID, status)
	}
}

func decodeCLISignatures(req map[string]any) {
	for _, c := range sliceMaps(req["contents"]) {
		for _, p := range sliceMaps(c["parts"]) {
			sig, ok := p["thoughtSignature"].(string)
			if !ok || sig == "" {
				continue
			}
			if raw, err := base64.StdEncoding.DecodeString(sig); err == nil {
				s := string(raw)
				if s == wire.PlaceholderSignature || strings.HasPrefix(s, wire.CLISignaturePrefix) {
					p["thoughtSignature"] = s
					continue
				}
			}
			if sig != wire.PlaceholderSignature && !strings.HasPrefix(sig, wire.CLISignaturePrefix) {
				delete(p, "thoughtSignature")
			}
		}
	}
}

func encodeCLISignatures(chunk map[string]any) {
	for _, cand := range sliceMaps(chunk["candidates"]) {
		content, _ := cand["content"].(map[string]any)
		for _, p := range sliceMaps(content["parts"]) {
			if sig, ok := p["thoughtSignature"].(string); ok && sig != "" {
				p["thoughtSignature"] = base64.StdEncoding.EncodeToString([]byte(sig))
			}
		}
	}
}

func extractCacheSessionID(sysRaw any) string {
	sys, ok := sysRaw.(map[string]any)
	if !ok {
		return ""
	}
	for _, p := range sliceMaps(sys["parts"]) {
		if txt, ok := p["text"].(string); ok {
			if m := sysConvIDRe.FindStringSubmatch(txt); len(m) == 2 {
				return m[1]
			}
		}
	}
	return ""
}

func mergeUnaryChunks(chunks []map[string]any) map[string]any {
	var parts []map[string]any
	var finish string
	var usage map[string]any
	for _, ch := range chunks {
		if u, ok := ch["usageMetadata"].(map[string]any); ok {
			usage = u
		}
		for _, cand := range sliceMaps(ch["candidates"]) {
			if fr, ok := cand["finishReason"].(string); ok && fr != "" {
				finish = fr
			}
			if content, ok := cand["content"].(map[string]any); ok {
				parts = append(parts, sliceMaps(content["parts"])...)
			}
		}
	}
	cand := map[string]any{"content": map[string]any{"role": "model", "parts": parts}}
	if finish != "" {
		cand["finishReason"] = finish
	}
	out := map[string]any{"candidates": []map[string]any{cand}}
	if usage != nil {
		out["usageMetadata"] = usage
	}
	return out
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"code": status, "message": msg, "status": "FAILED_PRECONDITION"},
	})
}
