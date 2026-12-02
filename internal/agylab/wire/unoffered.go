// SPDX-License-Identifier: MIT

package wire

import "fmt"

// MaxContinuations caps synthetic continuation retries for unoffered tool calls.
const MaxContinuations = 2

// ReplyScreener filters out function calls to tools not offered in the current step
// and builds a synthetic continuation request explaining the unavailable tool(s).
type ReplyScreener struct {
	offered    map[string]bool
	modelParts []map[string]any
	Rejected   []map[string]any
}

// NewReplyScreener creates a screener for the offered tool names (nil disables screening).
func NewReplyScreener(offered map[string]bool) *ReplyScreener {
	return &ReplyScreener{offered: offered}
}

// Screen filters chunk parts in-place; returns nil if the chunk contains only rejected calls.
func (s *ReplyScreener) Screen(chunk map[string]any) map[string]any {
	if len(s.offered) == 0 {
		return chunk
	}
	cands := sliceOfMaps(chunk["candidates"])
	if len(cands) == 0 {
		return chunk
	}
	content, _ := cands[0]["content"].(map[string]any)
	if content == nil {
		return chunk
	}
	parts := sliceOfMaps(content["parts"])
	var kept []map[string]any
	for _, p := range parts {
		if fc, ok := p["functionCall"].(map[string]any); ok {
			name, _ := fc["name"].(string)
			if name != "" && !s.offered[name] {
				s.Rejected = append(s.Rejected, p)
				s.modelParts = append(s.modelParts, p)
				continue
			}
		}
		kept = append(kept, p)
		s.modelParts = append(s.modelParts, p)
	}
	if len(s.Rejected) == 0 {
		return chunk
	}
	if len(kept) == 0 {
		return nil
	}
	content["parts"] = kept
	return chunk
}

// Continued appends rejected model calls and synthetic error responses so the model can recover.
func (s *ReplyScreener) Continued(req map[string]any) map[string]any {
	cp := make(map[string]any, len(req))
	for k, v := range req {
		cp[k] = v
	}
	contents := append([]map[string]any(nil), sliceOfMaps(req["contents"])...)
	contents = append(contents, map[string]any{
		"role":  "model",
		"parts": s.modelParts,
	})
	var respParts []map[string]any
	for _, p := range s.Rejected {
		fc, _ := p["functionCall"].(map[string]any)
		name, _ := fc["name"].(string)
		id, _ := fc["id"].(string)
		fr := map[string]any{
			"name": name,
			"response": map[string]any{
				"error": fmt.Sprintf("Tool %s is not available at this step.", name),
			},
		}
		if id != "" {
			fr["id"] = id
		}
		respParts = append(respParts, map[string]any{"functionResponse": fr})
	}
	contents = append(contents, map[string]any{
		"role":  "user",
		"parts": respParts,
	})
	cp["contents"] = contents
	return cp
}
