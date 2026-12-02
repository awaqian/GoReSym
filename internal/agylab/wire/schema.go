// SPDX-License-Identifier: MIT

// Package wire translates between Gemini GenerateContent payloads and OpenAI
// Chat Completions / Responses SSE wire formats, including encrypted reasoning replay
// and model discovery.
package wire

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/mandiant/GoReSym/internal/agylab/config"
	"github.com/mandiant/GoReSym/internal/agylab/stability"
)

var (
	integerKeywords = map[string]bool{
		"minItems": true, "maxItems": true, "minLength": true, "maxLength": true,
		"minProperties": true, "maxProperties": true,
	}
	subschemaKeys = map[string]bool{
		"items": true, "additionalProperties": true, "additionalItems": true,
		"unevaluatedProperties": true, "unevaluatedItems": true, "contains": true,
		"not": true, "if": true, "then": true, "else": true,
		"propertyNames": true, "contentSchema": true,
	}
	subschemaArrayKeys = map[string]bool{
		"allOf": true, "anyOf": true, "oneOf": true, "prefixItems": true,
	}
	subschemaMapKeys = map[string]bool{
		"properties": true, "patternProperties": true, "$defs": true,
		"definitions": true, "dependentSchemas": true, "dependencies": true,
	}
	digitsRe        = regexp.MustCompile(`^\d+$`)
	officialOpenAI  = regexp.MustCompile(`^https://api\.openai\.com(?:/|$)`)
	reasoningModelR = regexp.MustCompile(`(?i)^(?:o[1-9]|gpt-(?:[5-9]|\d{2,}))`)
)

// CacheHints carries prompt-caching and history stabilization directives for a single provider call.
type CacheHints struct {
	Key            string
	Session        string
	AllowedTools   []string
	SystemUpdate   string
	HistoryUpdates []stability.HistoryUpdate
}

// GenerateOptions parameterizes one Gemini -> OpenAI generation request.
type GenerateOptions struct {
	Connection      config.Connection
	APIKey          string
	Request         map[string]any
	ReasoningEffort string
	ServiceTier     string
	Cache           CacheHints
	OnChunk         func(chunk map[string]any) error
}

// GenerateResult captures provider usage and metadata from a completed stream.
type GenerateResult struct {
	Usage            map[string]any
	CacheWriteTokens int64
	ServiceTier      string
}

// IsOfficialOpenAI reports whether connection targets https://api.openai.com.
func IsOfficialOpenAI(conn config.Connection) bool {
	return officialOpenAI.MatchString(conn.BaseURL)
}

// UsesResponses decides whether to route through OpenAI Responses API vs Chat Completions.
func UsesResponses(conn config.Connection, req map[string]any, effort string) bool {
	if conn.Auth == "chatgpt" {
		return true
	}
	if !IsOfficialOpenAI(conn) {
		return conn.WireAPI == "responses"
	}
	if !reasoningModelR.MatchString(conn.Model) {
		return false
	}
	tools, _ := req["tools"].([]any)
	if len(tools) == 0 {
		if typed, ok := req["tools"].([]map[string]any); ok {
			return effort != "" || len(typed) > 0
		}
	}
	return effort != "" || len(tools) > 0
}

// SchemaForOpenAI recursively converts Gemini schema constructs to JSON Schema.
func SchemaForOpenAI(v any) any {
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return v
	}
	out := make(map[string]any, len(m))
	for k, val := range m {
		switch {
		case k == "type":
			switch t := val.(type) {
			case string:
				out[k] = strings.ToLower(t)
			case []any:
				arr := make([]any, len(t))
				for i, item := range t {
					if s, ok := item.(string); ok {
						arr[i] = strings.ToLower(s)
					} else {
						arr[i] = item
					}
				}
				out[k] = arr
			default:
				out[k] = val
			}
		case integerKeywords[k]:
			if s, ok := val.(string); ok && digitsRe.MatchString(s) {
				if n, err := strconv.ParseInt(s, 10, 64); err == nil {
					out[k] = n
					continue
				}
			}
			out[k] = val
		case (k == "items" || subschemaArrayKeys[k]):
			if arr, ok := val.([]any); ok {
				cp := make([]any, len(arr))
				for i, item := range arr {
					cp[i] = SchemaForOpenAI(item)
				}
				out[k] = cp
				continue
			}
			if subschemaKeys[k] {
				out[k] = SchemaForOpenAI(val)
				continue
			}
			out[k] = val
		case subschemaKeys[k]:
			out[k] = SchemaForOpenAI(val)
		case subschemaMapKeys[k]:
			if subMap, ok := val.(map[string]any); ok {
				cp := make(map[string]any, len(subMap))
				for name, sub := range subMap {
					cp[name] = SchemaForOpenAI(sub)
				}
				out[k] = cp
			} else {
				out[k] = val
			}
		default:
			out[k] = val
		}
	}
	return out
}

// ToolDefinition is an OpenAI Chat Completions tool wrapper.
type ToolDefinition struct {
	Type     string         `json:"type"`
	Function map[string]any `json:"function"`
}

// ToolsFor converts Gemini functionDeclarations to OpenAI tool definitions.
func ToolsFor(req map[string]any) []ToolDefinition {
	var out []ToolDefinition
	for _, entry := range sliceOfMaps(req["tools"]) {
		for _, decl := range sliceOfMaps(entry["functionDeclarations"]) {
			name, _ := decl["name"].(string)
			if name == "" {
				continue
			}
			fn := map[string]any{
				"name": name,
			}
			if desc, ok := decl["description"].(string); ok && desc != "" {
				fn["description"] = desc
			}
			if params := decl["parametersJsonSchema"]; params != nil {
				fn["parameters"] = params
			} else if params := decl["parameters"]; params != nil {
				fn["parameters"] = SchemaForOpenAI(params)
			} else {
				fn["parameters"] = map[string]any{"type": "object", "properties": map[string]any{}}
			}
			out = append(out, ToolDefinition{Type: "function", Function: fn})
		}
	}
	return out
}

type pendingCall struct {
	ID   string
	Name string
}

// MessagesFor converts Gemini systemInstruction + contents (with optional historyUpdates) into OpenAI messages.
func MessagesFor(req map[string]any, historyUpdates []stability.HistoryUpdate, updateRole string) ([]map[string]any, error) {
	if updateRole == "" {
		updateRole = "user"
	}
	var messages []map[string]any
	if sys, ok := req["systemInstruction"].(map[string]any); ok {
		parts, err := convertParts(sliceOfMaps(sys["parts"]))
		if err != nil {
			return nil, err
		}
		if len(parts) > 0 {
			for _, p := range parts {
				if p["type"] != "text" {
					return nil, errors.New("system instructions must contain text")
				}
			}
			messages = append(messages, map[string]any{
				"role":    "system",
				"content": compactParts(parts),
			})
		}
	}

	var pending []pendingCall
	var pendingUserParts []map[string]any
	callCounter := 0

	flushUser := func() {
		if len(pending) > 0 || len(pendingUserParts) == 0 {
			return
		}
		messages = append(messages, map[string]any{
			"role":    "user",
			"content": compactParts(pendingUserParts),
		})
		pendingUserParts = nil
	}

	addToolResult := func(fr map[string]any) error {
		id, _ := fr["id"].(string)
		name, _ := fr["name"].(string)
		pos := -1
		for i, c := range pending {
			if (id != "" && c.ID == id) || (id == "" && c.Name == name) {
				pos = i
				break
			}
		}
		if pos < 0 {
			return fmt.Errorf("tool result %q (%s) has no matching call", name, id)
		}
		call := pending[pos]
		pending = append(pending[:pos], pending[pos+1:]...)
		var contentStr string
		switch resp := fr["response"].(type) {
		case string:
			contentStr = resp
		case nil:
			contentStr = "{}"
		default:
			b, _ := json.Marshal(resp)
			contentStr = string(b)
		}
		messages = append(messages, map[string]any{
			"role":         "tool",
			"tool_call_id": call.ID,
			"content":      contentStr,
		})
		if extra := sliceOfMaps(fr["parts"]); len(extra) > 0 {
			conv, err := convertParts(extra)
			if err != nil {
				return err
			}
			pendingUserParts = append(pendingUserParts, conv...)
		}
		return nil
	}

	contents := sliceOfMaps(req["contents"])
	nextUpdate := 0
	for idx := 0; idx <= len(contents); idx++ {
		for nextUpdate < len(historyUpdates) && historyUpdates[nextUpdate].After == idx {
			flushUser()
			messages = append(messages, map[string]any{
				"role":    updateRole,
				"content": historyUpdates[nextUpdate].Text,
			})
			nextUpdate++
		}
		if idx == len(contents) {
			break
		}
		c := contents[idx]
		role, _ := c["role"].(string)
		parts := sliceOfMaps(c["parts"])

		var textParts []map[string]any
		var thoughts []string
		var toolCalls []map[string]any
		var toolResults []map[string]any

		for _, p := range parts {
			if fr, ok := p["functionResponse"].(map[string]any); ok {
				toolResults = append(toolResults, fr)
				continue
			}
			if fc, ok := p["functionCall"].(map[string]any); ok {
				callID, _ := fc["id"].(string)
				if callID == "" {
					callCounter++
					callID = fmt.Sprintf("call_%d", callCounter)
				}
				name, _ := fc["name"].(string)
				argsBytes, _ := json.Marshal(nonNilMap(fc["args"]))
				toolCalls = append(toolCalls, map[string]any{
					"id":   callID,
					"type": "function",
					"function": map[string]any{
						"name":      name,
						"arguments": string(argsBytes),
					},
				})
				pending = append(pending, pendingCall{ID: callID, Name: name})
				continue
			}
			if thought, _ := p["thought"].(bool); thought {
				if txt, ok := p["text"].(string); ok && txt != "" {
					thoughts = append(thoughts, txt)
				}
				continue
			}
			conv, err := convertPart(p)
			if err != nil {
				return nil, err
			}
			if conv != nil {
				textParts = append(textParts, conv)
			}
		}

		for _, fr := range toolResults {
			if err := addToolResult(fr); err != nil {
				return nil, err
			}
		}
		flushUser()

		if role == "model" || role == "assistant" {
			if len(textParts) > 0 || len(toolCalls) > 0 || len(thoughts) > 0 {
				msg := map[string]any{"role": "assistant"}
				if len(textParts) > 0 {
					msg["content"] = compactParts(textParts)
				} else {
					msg["content"] = nil
				}
				if len(thoughts) > 0 {
					msg["reasoning_content"] = strings.Join(thoughts, "")
				}
				if len(toolCalls) > 0 {
					msg["tool_calls"] = toolCalls
				}
				messages = append(messages, msg)
			}
		} else if len(textParts) > 0 {
			pendingUserParts = append(pendingUserParts, textParts...)
			flushUser()
		}
	}
	flushUser()
	return messages, nil
}

func convertParts(parts []map[string]any) ([]map[string]any, error) {
	var out []map[string]any
	for _, p := range parts {
		cp, err := convertPart(p)
		if err != nil {
			return nil, err
		}
		if cp != nil {
			out = append(out, cp)
		}
	}
	return out, nil
}

func convertPart(p map[string]any) (map[string]any, error) {
	if txt, ok := p["text"].(string); ok {
		return map[string]any{"type": "text", "text": txt}, nil
	}
	if inl, ok := p["inlineData"].(map[string]any); ok {
		mime, _ := inl["mimeType"].(string)
		data, _ := inl["data"].(string)
		if strings.HasPrefix(mime, "image/") && data != "" {
			return map[string]any{
				"type":      "image_url",
				"image_url": map[string]any{"url": fmt.Sprintf("data:%s;base64,%s", mime, data)},
			}, nil
		}
		return nil, errors.New("provider does not support non-image inlineData attachment")
	}
	return nil, nil
}

func compactParts(parts []map[string]any) any {
	for _, p := range parts {
		if p["type"] == "image_url" {
			return parts
		}
	}
	var b strings.Builder
	for _, p := range parts {
		if t, ok := p["text"].(string); ok {
			b.WriteString(t)
		}
	}
	return b.String()
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

func sliceOfMaps(v any) []map[string]any {
	switch t := v.(type) {
	case []map[string]any:
		return t
	case []any:
		out := make([]map[string]any, 0, len(t))
		for _, item := range t {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func nonNilMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return map[string]any{}
}
