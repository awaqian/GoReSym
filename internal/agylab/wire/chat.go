// SPDX-License-Identifier: MIT

package wire

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxStreamLineBytes = 8 * 1024 * 1024

// Generate routes a Gemini request to either OpenAI Responses API or OpenAI Chat Completions.
func Generate(ctx context.Context, client *http.Client, opts GenerateOptions) (GenerateResult, error) {
	if UsesResponses(opts.Connection, opts.Request, opts.ReasoningEffort) {
		return generateResponses(ctx, client, opts)
	}
	return generateChat(ctx, client, opts)
}

func generateChat(ctx context.Context, client *http.Client, opts GenerateOptions) (GenerateResult, error) {
	if opts.Connection.Model == "" {
		return GenerateResult{}, errors.New("model name is required")
	}
	messages, err := MessagesFor(opts.Request, opts.Cache.HistoryUpdates, "user")
	if err != nil {
		return GenerateResult{}, err
	}
	if opts.Cache.SystemUpdate != "" {
		messages = append(messages, map[string]any{
			"role":    "user",
			"content": opts.Cache.SystemUpdate,
		})
	}
	payload := map[string]any{
		"model":          opts.Connection.Model,
		"messages":       messages,
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
	}
	official := IsOfficialOpenAI(opts.Connection)
	if genCfg, ok := opts.Request["generationConfig"].(map[string]any); ok {
		if maxOut, ok := genCfg["maxOutputTokens"]; ok {
			if official {
				payload["max_completion_tokens"] = maxOut
			} else {
				payload["max_tokens"] = maxOut
			}
		}
		if temp, ok := genCfg["temperature"]; ok {
			payload["temperature"] = temp
		}
	}
	if opts.ReasoningEffort != "" {
		payload["reasoning_effort"] = opts.ReasoningEffort
	}
	if official && opts.Cache.Key != "" {
		payload["prompt_cache_key"] = opts.Cache.Key
	}
	tools := ToolsFor(opts.Request)
	if len(tools) > 0 {
		payload["tools"] = tools
		if tc, ok := opts.Request["toolConfig"].(map[string]any); ok {
			if fcc, ok := tc["functionCallingConfig"].(map[string]any); ok {
				switch mode, _ := fcc["mode"].(string); mode {
				case "ANY":
					payload["tool_choice"] = "required"
				case "NONE":
					payload["tool_choice"] = "none"
				}
			}
		}
	}

	endpoint := opts.Connection.BaseURL + "/chat/completions"
	headers := buildProviderHeaders(opts)
	resp, err := postStreamWithRetry(ctx, client, endpoint, headers, payload)
	if err != nil {
		return GenerateResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return GenerateResult{}, readProviderHTTPError(resp)
	}

	type toolBuf struct {
		ID   string
		Name string
		Args strings.Builder
	}
	toolCalls := map[int]*toolBuf{}
	var toolOrder []int
	var lastUsage map[string]any
	var finishReason string

	err = readSSE(resp.Body, func(data string) error {
		if data == "[DONE]" {
			return nil
		}
		var ev map[string]any
		if json.Unmarshal([]byte(data), &ev) != nil {
			return nil
		}
		if u, ok := ev["usage"].(map[string]any); ok {
			lastUsage = convertChatUsage(u)
		}
		choices := sliceOfMaps(ev["choices"])
		if len(choices) == 0 {
			if lastUsage != nil && opts.OnChunk != nil {
				return opts.OnChunk(map[string]any{"usageMetadata": lastUsage})
			}
			return nil
		}
		ch := choices[0]
		if fr, ok := ch["finish_reason"].(string); ok && fr != "" {
			finishReason = mapFinishReason(fr)
		}
		delta, _ := ch["delta"].(map[string]any)
		var parts []map[string]any
		if delta != nil {
			if r, ok := stringField(delta, "reasoning_content", "reasoning"); ok && r != "" {
				parts = append(parts, map[string]any{"text": r, "thought": true})
			}
			if c, ok := stringField(delta, "content", "refusal"); ok && c != "" {
				parts = append(parts, map[string]any{"text": c})
			}
			for _, tc := range sliceOfMaps(delta["tool_calls"]) {
				idx := int(numberField(tc["index"]))
				tb, ok := toolCalls[idx]
				if !ok {
					tb = &toolBuf{}
					toolCalls[idx] = tb
					toolOrder = append(toolOrder, idx)
				}
				if id, ok := tc["id"].(string); ok && id != "" {
					tb.ID = id
				}
				if fn, ok := tc["function"].(map[string]any); ok {
					if n, ok := fn["name"].(string); ok && n != "" {
						tb.Name = n
					}
					if a, ok := fn["arguments"].(string); ok && a != "" {
						tb.Args.WriteString(a)
					}
				}
			}
		}
		if finishReason != "" && len(toolOrder) > 0 {
			for _, idx := range toolOrder {
				tb := toolCalls[idx]
				args := map[string]any{}
				if rawArgs := strings.TrimSpace(tb.Args.String()); rawArgs != "" {
					_ = json.Unmarshal([]byte(rawArgs), &args)
				}
				call := map[string]any{"name": tb.Name, "args": args}
				if tb.ID != "" {
					call["id"] = tb.ID
				}
				parts = append(parts, map[string]any{"functionCall": call})
			}
			toolOrder = nil
			toolCalls = map[int]*toolBuf{}
		}
		if len(parts) > 0 || finishReason != "" || lastUsage != nil {
			chunk := map[string]any{}
			if len(parts) > 0 || finishReason != "" {
				cand := map[string]any{
					"content": map[string]any{
						"role":  "model",
						"parts": parts,
					},
				}
				if finishReason != "" {
					cand["finishReason"] = finishReason
					finishReason = ""
				}
				chunk["candidates"] = []map[string]any{cand}
			}
			if lastUsage != nil {
				chunk["usageMetadata"] = lastUsage
			}
			if opts.OnChunk != nil {
				return opts.OnChunk(chunk)
			}
		}
		return nil
	})
	if err != nil {
		return GenerateResult{}, err
	}
	return GenerateResult{Usage: lastUsage}, nil
}

func buildProviderHeaders(opts GenerateOptions) http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "text/event-stream")
	if opts.APIKey != "" {
		h.Set("Authorization", "Bearer "+opts.APIKey)
	}
	if opts.Connection.Auth == "chatgpt" {
		if opts.Cache.Session != "" {
			h.Set("session-id", opts.Cache.Session)
		}
		return h
	}
	h.Set("User-Agent", "agy-lab")
	if opts.Cache.Session != "" {
		h.Set("x-session-id", opts.Cache.Session)
		if hostOf(opts.Connection.BaseURL) == "api.x.ai" {
			h.Set("x-grok-conv-id", opts.Cache.Session)
		}
	}
	return h
}

func postStreamWithRetry(ctx context.Context, client *http.Client, endpoint string, headers http.Header, body any) (*http.Response, error) {
	if client == nil {
		client = &http.Client{Timeout: 0}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	delays := []time.Duration{0, 1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second}
	var lastErr error
	for attempt, d := range delays {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(d):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header = headers.Clone()
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		return resp, nil
	}
	return nil, lastErr
}

func readProviderHTTPError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	msg := strings.TrimSpace(string(b))
	var doc struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &doc) == nil && doc.Error.Message != "" {
		msg = doc.Error.Message
	}
	if msg == "" {
		msg = resp.Status
	}
	return fmt.Errorf("provider HTTP %d: %s", resp.StatusCode, msg)
}

func readSSE(r io.Reader, onData func(string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxStreamLineBytes)
	var buf strings.Builder
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			if buf.Len() > 0 {
				data := strings.TrimSpace(buf.String())
				buf.Reset()
				if err := onData(data); err != nil {
					return err
				}
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			if buf.Len() > 0 {
				buf.WriteByte('\n')
			}
			buf.WriteString(strings.TrimLeft(line[5:], " "))
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if buf.Len() > 0 {
		return onData(strings.TrimSpace(buf.String()))
	}
	return nil
}

func convertChatUsage(u map[string]any) map[string]any {
	prompt := int64(numberField(u["prompt_tokens"]))
	comp := int64(numberField(u["completion_tokens"]))
	total := int64(numberField(u["total_tokens"]))
	var cached int64
	if det, ok := u["prompt_tokens_details"].(map[string]any); ok {
		cached = int64(numberField(det["cached_tokens"]))
	}
	if cached == 0 {
		cached = int64(numberField(u["prompt_cache_hit_tokens"]))
	}
	if total == 0 {
		total = prompt + comp
	}
	out := map[string]any{
		"promptTokenCount":     prompt,
		"candidatesTokenCount": comp,
		"totalTokenCount":      total,
	}
	if cached > 0 {
		out["cachedContentTokenCount"] = cached
	}
	return out
}

func mapFinishReason(r string) string {
	switch r {
	case "stop", "tool_calls":
		return "STOP"
	case "length":
		return "MAX_TOKENS"
	case "content_filter":
		return "SAFETY"
	default:
		return "STOP"
	}
}

func stringField(m map[string]any, keys ...string) (string, bool) {
	for _, k := range keys {
		if s, ok := m[k].(string); ok {
			return s, true
		}
	}
	return "", false
}

func numberField(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case int:
		return float64(t)
	case int64:
		return float64(t)
	case string:
		n, _ := strconv.ParseFloat(t, 64)
		return n
	default:
		return 0
	}
}
