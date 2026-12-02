// SPDX-License-Identifier: MIT

package inventory

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	MaxDepth  = 24
	MaxValues = 64
	MaxSample = 8 * 1024 * 1024
)

var sensitiveKeyRe = regexp.MustCompile(`(?i)(?:project|email|user|account|secret|password|credential|cookie|session|^auth|(?:^|_)token$|(?:^|_)key$)`)

var (
	rolePaths = map[string]bool{
		".contents[].role":                       true,
		".request.contents[].role":               true,
		".candidates[].content.role":             true,
		".response.candidates[].content.role":    true,
	}
	enumPaths = map[string]bool{
		".requestType":                           true,
		".toolConfig.functionCallingConfig.mode": true,
		".request.toolConfig.functionCallingConfig.mode": true,
		".candidates[].finishReason":             true,
		".response.candidates[].finishReason":    true,
	}
	toolPaths = map[string]bool{
		".tools[].functionDeclarations[].name":                         true,
		".request.tools[].functionDeclarations[].name":                 true,
		".toolConfig.functionCallingConfig.allowedFunctionNames[]":     true,
		".request.toolConfig.functionCallingConfig.allowedFunctionNames[]": true,
		".contents[].parts[].functionCall.name":                        true,
		".request.contents[].parts[].functionCall.name":                true,
		".candidates[].content.parts[].functionCall.name":              true,
		".response.candidates[].content.parts[].functionCall.name":     true,
	}
	modelFieldNames = map[string]bool{
		"model": true, "modelId": true, "displayName": true, "apiProvider": true, "modelProvider": true,
	}
	orchFlagRe = regexp.MustCompile(`(?i)orchestrator|aicode`)
)

// AddShape merges the structural JSON shape of val into shape map without leaking sensitive values.
func AddShape(shape map[string]any, val any, path string, depth int, tainted bool) {
	if shape == nil || depth > MaxDepth {
		return
	}
	if path == ".functionResponse.response" || strings.HasSuffix(path, ".functionResponse.response") {
		recordShapeType(shape, path, "object(redacted)")
		return
	}
	switch v := val.(type) {
	case nil:
		recordShapeType(shape, path, "null")
	case bool:
		recordShapeType(shape, path, "boolean")
	case float64:
		recordShapeType(shape, path, "number")
	case string:
		recordShapeType(shape, path, "string")
		if !tainted && len(v) <= 200 && isAllowlistedValue(path) {
			recordShapeValue(shape, path, v)
		}
	case []any:
		recordShapeType(shape, path, "array")
		elemPath := path + "[]"
		for _, item := range v {
			AddShape(shape, item, elemPath, depth+1, tainted)
		}
	case map[string]any:
		recordShapeType(shape, path, "object")
		for k, child := range v {
			childTainted := tainted || sensitiveKeyRe.MatchString(k)
			childPath := path + "." + k
			AddShape(shape, child, childPath, depth+1, childTainted)
			if !childTainted && modelFieldNames[k] {
				if s, ok := child.(string); ok && len(s) <= 200 {
					recordShapeValue(shape, childPath, s)
				}
			}
		}
	}
}

func isAllowlistedValue(path string) bool {
	return rolePaths[path] || enumPaths[path] || toolPaths[path]
}

func recordShapeType(shape map[string]any, path, kind string) {
	if path == "" {
		path = "$"
	}
	entry, ok := shape[path].(map[string]any)
	if !ok {
		entry = map[string]any{"types": []string{kind}}
		shape[path] = entry
		return
	}
	types, _ := entry["types"].([]string)
	for _, t := range types {
		if t == kind {
			return
		}
	}
	entry["types"] = append(types, kind)
}

func recordShapeValue(shape map[string]any, path, val string) {
	entry, ok := shape[path].(map[string]any)
	if !ok {
		entry = map[string]any{"types": []string{"string"}}
		shape[path] = entry
	}
	vals, _ := entry["values"].([]string)
	if len(vals) >= MaxValues {
		return
	}
	for _, existing := range vals {
		if existing == val {
			return
		}
	}
	entry["values"] = append(vals, val)
}

// OutlineContents summarizes conversation roles and tool calls without storing prompt text.
func OutlineContents(contents any) []string {
	arr, ok := contents.([]any)
	if !ok {
		if typed, ok2 := contents.([]map[string]any); ok2 {
			for _, m := range typed {
				arr = append(arr, m)
			}
		} else {
			return nil
		}
	}
	var out []string
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		if role == "" {
			role = "unknown"
		}
		var partsSummary []string
		if parts, ok := m["parts"].([]any); ok {
			for _, p := range parts {
				pm, ok := p.(map[string]any)
				if !ok {
					continue
				}
				switch {
				case pm["text"] != nil:
					if thought, _ := pm["thought"].(bool); thought {
						partsSummary = append(partsSummary, "thought")
					} else {
						partsSummary = append(partsSummary, "text")
					}
				case pm["inlineData"] != nil:
					partsSummary = append(partsSummary, "inlineData")
				case pm["functionCall"] != nil:
					fc, _ := pm["functionCall"].(map[string]any)
					name, _ := fc["name"].(string)
					id, _ := fc["id"].(string)
					if _, hasSig := pm["thoughtSignature"]; hasSig {
						partsSummary = append(partsSummary, fmt.Sprintf("call(%s#%s,sig)", name, id))
					} else {
						partsSummary = append(partsSummary, fmt.Sprintf("call(%s#%s)", name, id))
					}
				case pm["functionResponse"] != nil:
					fr, _ := pm["functionResponse"].(map[string]any)
					name, _ := fr["name"].(string)
					partsSummary = append(partsSummary, fmt.Sprintf("result(%s)", name))
				}
			}
		}
		out = append(out, fmt.Sprintf("%s: %s", role, strings.Join(partsSummary, "+")))
	}
	return out
}

// ExtractOrchestratorFlags pulls orchestrator/aicode experiment flags from listExperiments JSON.
func ExtractOrchestratorFlags(doc map[string]any) []string {
	var flags []string
	seen := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case []any:
			for _, item := range t {
				walk(item)
			}
		case map[string]any:
			if name, ok := t["name"].(string); ok && name != "" {
				if orchFlagRe.MatchString(name) || name == "enable-inference-traffic-migration" || name == "plan-execute-config.executionModel" {
					if !seen[name] {
						seen[name] = true
						flags = append(flags, name)
					}
				}
			}
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(doc)
	sort.Strings(flags)
	return flags
}
