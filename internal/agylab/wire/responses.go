// SPDX-License-Identifier: MIT

package wire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/mandiant/GoReSym/internal/agylab/config"
	"github.com/mandiant/GoReSym/internal/agylab/stability"
)

func generateResponses(ctx context.Context, client *http.Client, opts GenerateOptions) (GenerateResult, error) {
	payload, err := BuildResponsesPayload(opts.Connection, opts.Request, opts.ReasoningEffort, opts.Cache, opts.ServiceTier)
	if err != nil {
		return GenerateResult{}, err
	}
	base := opts.Connection.BaseURL
	if base == "" {
		base = config.SIWCResourceURL
	}
	endpoint := strings.TrimRight(base, "/") + "/responses"
	headers := buildProviderHeaders(opts)
	resp, err := postStreamWithRetry(ctx, client, endpoint, headers, payload)
	if err != nil {
		return GenerateResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return GenerateResult{}, readProviderHTTPError(resp)
	}

	var result GenerateResult
	official := IsOfficialOpenAI(opts.Connection) || opts.Connection.Auth == "chatgpt"
	err = readSSE(resp.Body, func(data string) error {
		if data == "[DONE]" {
			return nil
		}
		var ev map[string]any
		if json.Unmarshal([]byte(data), &ev) != nil {
			return nil
		}
		evType, _ := ev["type"].(string)
		switch evType {
		case "response.output_text.delta", "response.refusal.delta":
			if delta, _ := ev["delta"].(string); delta != "" && opts.OnChunk != nil {
				return opts.OnChunk(map[string]any{
					"candidates": []map[string]any{{
						"content": map[string]any{
							"role":  "model",
							"parts": []map[string]any{{"text": delta}},
						},
					}},
				})
			}
		case "response.reasoning_summary_text.delta":
			if delta, _ := ev["delta"].(string); delta != "" && opts.OnChunk != nil {
				return opts.OnChunk(map[string]any{
					"candidates": []map[string]any{{
						"content": map[string]any{
							"role":  "model",
							"parts": []map[string]any{{"text": delta, "thought": true}},
						},
					}},
				})
			}
		case "response.reasoning_text.delta":
			if !official {
				if delta, _ := ev["delta"].(string); delta != "" && opts.OnChunk != nil {
					return opts.OnChunk(map[string]any{
						"candidates": []map[string]any{{
							"content": map[string]any{
								"role":  "model",
								"parts": []map[string]any{{"text": delta, "thought": true}},
							},
						}},
					})
				}
			}
		case "response.completed", "response.incomplete":
			respObj, _ := ev["response"].(map[string]any)
			if respObj == nil {
				return nil
			}
			if st, _ := respObj["service_tier"].(string); st != "" {
				result.ServiceTier = st
			}
			parts := extractResponsesCalls(respObj["output"])
			var usage map[string]any
			if u, ok := respObj["usage"].(map[string]any); ok {
				usage = convertResponsesUsage(u)
				result.Usage = usage
			}
			finish := "STOP"
			if evType == "response.incomplete" {
				finish = "MAX_TOKENS"
			}
			chunk := map[string]any{
				"candidates": []map[string]any{{
					"content": map[string]any{
						"role":  "model",
						"parts": parts,
					},
					"finishReason": finish,
				}},
			}
			if usage != nil {
				chunk["usageMetadata"] = usage
			}
			if opts.OnChunk != nil {
				return opts.OnChunk(chunk)
			}
		case "error", "response.failed":
			msg := "responses stream error"
			if errObj, ok := ev["error"].(map[string]any); ok {
				if m, _ := errObj["message"].(string); m != "" {
					msg = m
				}
			}
			return errors.New(msg)
		}
		return nil
	})
	return result, err
}

// BuildResponsesPayload translates a Gemini request into an OpenAI Responses API JSON body.
func BuildResponsesPayload(conn config.Connection, req map[string]any, effort string, cache CacheHints, serviceTier string) (map[string]any, error) {
	if conn.Model == "" {
		return nil, errors.New("model name is required")
	}
	updateRole := "developer"
	if conn.WireAPI == "responses" && !IsOfficialOpenAI(conn) && conn.Auth != "chatgpt" {
		updateRole = "user"
	}
	input, err := buildResponsesInput(req, cache.HistoryUpdates, updateRole)
	if err != nil {
		return nil, err
	}
	if cache.SystemUpdate != "" {
		input = append(input, map[string]any{"role": updateRole, "content": cache.SystemUpdate})
	}
	toolsPayload := responsesToolFields(req, cache.AllowedTools)

	if conn.Auth == "chatgpt" {
		if len(input) > 0 && input[0]["role"] == "system" {
			input[0]["role"] = "developer"
		}
		payload := map[string]any{
			"model":  conn.Model,
			"input":  input,
			"store":  false,
			"stream": true,
		}
		if tier := siwcServiceTier(serviceTier); tier != "" {
			payload["service_tier"] = tier
		}
		if effort != "" {
			payload["reasoning"] = map[string]any{"effort": effort}
		}
		if cache.Key != "" {
			payload["prompt_cache_key"] = cache.Key
		}
		if _, hasTools := toolsPayload["tools"]; hasTools {
			payload["parallel_tool_calls"] = false
			payload["include"] = []string{"reasoning.encrypted_content"}
		}
		for k, v := range toolsPayload {
			payload[k] = v
		}
		return payload, nil
	}

	payload := map[string]any{
		"model":               conn.Model,
		"input":               input,
		"store":               false,
		"stream":              true,
		"parallel_tool_calls": false,
	}
	if IsOfficialOpenAI(conn) {
		payload["include"] = []string{"reasoning.encrypted_content"}
		if cache.Key != "" {
			payload["prompt_cache_key"] = cache.Key
		}
	}
	if effort != "" {
		payload["reasoning"] = map[string]any{"effort": effort}
	}
	if genCfg, ok := req["generationConfig"].(map[string]any); ok {
		if maxOut, ok := genCfg["maxOutputTokens"]; ok {
			payload["max_output_tokens"] = maxOut
		}
	}
	for k, v := range toolsPayload {
		payload[k] = v
	}
	return payload, nil
}

func buildResponsesInput(req map[string]any, historyUpdates []stability.HistoryUpdate, updateRole string) ([]map[string]any, error) {
	signatures := collectCallSignatures(req)
	originalCallIDs := map[string]string{}
	msgs, err := MessagesFor(req, historyUpdates, updateRole)
	if err != nil {
		return nil, err
	}
	var input []map[string]any
	for _, m := range msgs {
		role, _ := m["role"].(string)
		if role == "tool" {
			tcid, _ := m["tool_call_id"].(string)
			if orig, ok := originalCallIDs[tcid]; ok {
				tcid = orig
			}
			input = append(input, map[string]any{
				"type":    "function_call_output",
				"call_id": tcid,
				"output":  m["content"],
			})
			continue
		}
		if role != "assistant" {
			input = append(input, map[string]any{
				"role":    role,
				"content": toInputContent(m["content"]),
			})
			continue
		}
		content := m["content"]
		tcs := sliceOfMaps(m["tool_calls"])
		for _, tc := range tcs {
			id, _ := tc["id"].(string)
			fn, _ := tc["function"].(map[string]any)
			if rp, ok := signatures[id]; ok {
				if content != nil {
					input = append(input, map[string]any{"role": "assistant", "content": toInputContent(content)})
				}
				input = append(input, rp.Prefix...)
				input = append(input, rp.Call)
				if origID, _ := rp.Call["call_id"].(string); origID != "" {
					originalCallIDs[id] = origID
				}
			} else {
				if content != nil {
					input = append(input, map[string]any{"role": "assistant", "content": toInputContent(content)})
				}
				input = append(input, map[string]any{
					"type":      "function_call",
					"call_id":   id,
					"name":      fn["name"],
					"arguments": fn["arguments"],
				})
			}
			content = nil
		}
		if content != nil {
			input = append(input, map[string]any{"role": "assistant", "content": toInputContent(content)})
		}
	}
	return input, nil
}

func collectCallSignatures(req map[string]any) map[string]*reasoningPayload {
	out := map[string]*reasoningPayload{}
	counter := 0
	for _, c := range sliceOfMaps(req["contents"]) {
		if role, _ := c["role"].(string); role != "model" && role != "assistant" {
			continue
		}
		for _, p := range sliceOfMaps(c["parts"]) {
			fc, ok := p["functionCall"].(map[string]any)
			if !ok {
				continue
			}
			id, _ := fc["id"].(string)
			if id == "" {
				counter++
				id = fmt.Sprintf("call_history_%d", counter)
			}
			sig, _ := p["thoughtSignature"].(string)
			if rp, ok := decodeReasoningSignature(sig); ok {
				out[id] = rp
			}
		}
	}
	return out
}

func toInputContent(c any) any {
	switch t := c.(type) {
	case string:
		return t
	case []map[string]any:
		out := make([]map[string]any, 0, len(t))
		for _, p := range t {
			if p["type"] == "text" {
				out = append(out, map[string]any{"type": "input_text", "text": p["text"]})
			} else if img, ok := p["image_url"].(map[string]any); ok {
				out = append(out, map[string]any{"type": "input_image", "image_url": img["url"], "detail": "auto"})
			}
		}
		return out
	default:
		return c
	}
}

func responsesToolFields(req map[string]any, allowedTools []string) map[string]any {
	tools := ToolsFor(req)
	if len(tools) == 0 {
		return map[string]any{}
	}
	respTools := make([]map[string]any, 0, len(tools))
	allNames := make([]string, 0, len(tools))
	for _, t := range tools {
		entry := map[string]any{
			"type":   "function",
			"strict": false,
		}
		for k, v := range t.Function {
			entry[k] = v
		}
		if name, _ := t.Function["name"].(string); name != "" {
			allNames = append(allNames, name)
		}
		respTools = append(respTools, entry)
	}
	callable := allNames
	if len(allowedTools) > 0 {
		callable = append([]string(nil), allowedTools...)
	}
	var mode string
	if tc, ok := req["toolConfig"].(map[string]any); ok {
		if fcc, ok := tc["functionCallingConfig"].(map[string]any); ok {
			mode, _ = fcc["mode"].(string)
			if afn, ok := fcc["allowedFunctionNames"].([]any); ok && len(afn) > 0 {
				allowedSet := map[string]bool{}
				for _, x := range afn {
					if s, ok := x.(string); ok {
						allowedSet[s] = true
					}
				}
				var filtered []string
				for _, n := range callable {
					if allowedSet[n] {
						filtered = append(filtered, n)
					}
				}
				callable = filtered
			}
		}
	}
	if mode == "NONE" || len(callable) == 0 {
		return map[string]any{"tools": respTools, "tool_choice": "none"}
	}
	choiceMode := "auto"
	if mode == "ANY" {
		choiceMode = "required"
	}
	if len(callable) == len(respTools) {
		if choiceMode == "required" {
			return map[string]any{"tools": respTools, "tool_choice": "required"}
		}
		return map[string]any{"tools": respTools}
	}
	allowedObjs := make([]map[string]any, 0, len(callable))
	for _, n := range callable {
		allowedObjs = append(allowedObjs, map[string]any{"type": "function", "name": n})
	}
	return map[string]any{
		"tools": respTools,
		"tool_choice": map[string]any{
			"type":  "allowed_tools",
			"mode":  choiceMode,
			"tools": allowedObjs,
		},
	}
}

func extractResponsesCalls(outputRaw any) []map[string]any {
	items := sliceOfMaps(outputRaw)
	var parts []map[string]any
	var prefix []map[string]any
	for _, item := range items {
		t, _ := item["type"].(string)
		switch t {
		case "reasoning", "message":
			prefix = append(prefix, item)
		case "function_call":
			name, _ := item["name"].(string)
			callID, _ := item["call_id"].(string)
			args := map[string]any{}
			if argStr, _ := item["arguments"].(string); strings.TrimSpace(argStr) != "" {
				_ = json.Unmarshal([]byte(argStr), &args)
			}
			part := map[string]any{
				"functionCall": map[string]any{
					"id":   callID,
					"name": name,
					"args": args,
				},
			}
			if sig, err := encodeReasoningSignature(item, prefix); err == nil {
				part["thoughtSignature"] = sig
			}
			prefix = nil
			parts = append(parts, part)
		}
	}
	return parts
}

func convertResponsesUsage(u map[string]any) map[string]any {
	inTok := int64(numberField(u["input_tokens"]))
	outTok := int64(numberField(u["output_tokens"]))
	total := int64(numberField(u["total_tokens"]))
	var cached, reasoning int64
	if det, ok := u["input_tokens_details"].(map[string]any); ok {
		cached = int64(numberField(det["cached_tokens"]))
	}
	if det, ok := u["output_tokens_details"].(map[string]any); ok {
		reasoning = int64(numberField(det["reasoning_tokens"]))
	}
	if total == 0 {
		total = inTok + outTok
	}
	out := map[string]any{
		"promptTokenCount":     inTok,
		"candidatesTokenCount": outTok,
		"totalTokenCount":      total,
	}
	if cached > 0 {
		out["cachedContentTokenCount"] = cached
	}
	if reasoning > 0 {
		out["thoughtsTokenCount"] = reasoning
	}
	return out
}

func siwcServiceTier(tier string) string {
	switch tier {
	case "fast":
		return "priority"
	case "ultrafast":
		return "ultrafast"
	default:
		return ""
	}
}
