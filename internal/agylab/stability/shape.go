// SPDX-License-Identifier: MIT

// Package stability implements tool declaration ordering stability,
// system instruction prefix/history stabilization, and zero-text prefix shape digests.
package stability

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// SectionShape describes one section of a system prompt without storing text.
type SectionShape struct {
	Hash   string `json:"hash"`
	Length int    `json:"length"`
	Label  string `json:"label,omitempty"`
}

// ToolShape describes one tool declaration without storing schema text.
type ToolShape struct {
	Name string `json:"name"`
	Hash string `json:"hash"`
}

// PrefixShape holds cryptographic digests of system prompt and tools.
type PrefixShape struct {
	System         string         `json:"system"`
	Tools          string         `json:"tools"`
	SystemSections []SectionShape `json:"systemSections,omitempty"`
	ToolList       []ToolShape    `json:"toolList,omitempty"`
}

// Digest returns a truncated SHA-256 hex digest (16 chars) over JSON-serialized values.
func Digest(values ...any) string {
	h := sha256.New()
	for _, v := range values {
		if v == nil {
			h.Write([]byte("null\x00"))
			continue
		}
		b, err := json.Marshal(v)
		if err != nil {
			h.Write([]byte("null\x00"))
			continue
		}
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// ComputePrefixShape hashes systemInstruction and tool declarations cleanly.
func ComputePrefixShape(systemInstruction map[string]any, tools []map[string]any) PrefixShape {
	var sections []SectionShape
	if parts, ok := extractParts(systemInstruction); ok {
		for _, p := range parts {
			txt, _ := p["text"].(string)
			for _, para := range splitParagraphs(txt) {
				lbl := ""
				switch {
				case strings.Contains(para, "<identity>"):
					lbl = "<identity>"
				case strings.Contains(para, "# Task Context"):
					lbl = "# Task Context"
				}
				sections = append(sections, SectionShape{
					Hash:   Digest(para)[:8],
					Length: len(para),
					Label:  lbl,
				})
			}
		}
	}
	var toolList []ToolShape
	for _, decl := range extractToolDecls(tools) {
		name, _ := decl["name"].(string)
		toolList = append(toolList, ToolShape{
			Name: name,
			Hash: Digest(decl)[:8],
		})
	}
	return PrefixShape{
		System:         Digest(systemInstruction),
		Tools:          Digest(tools),
		SystemSections: sections,
		ToolList:       toolList,
	}
}

func extractParts(sys map[string]any) ([]map[string]any, bool) {
	if sys == nil {
		return nil, false
	}
	raw, ok := sys["parts"]
	if !ok {
		return nil, false
	}
	switch t := raw.(type) {
	case []map[string]any:
		return t, len(t) > 0
	case []any:
		out := make([]map[string]any, 0, len(t))
		for _, item := range t {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out, len(out) > 0
	default:
		return nil, false
	}
}

func extractToolDecls(tools []map[string]any) []map[string]any {
	var decls []map[string]any
	for _, entry := range tools {
		raw, ok := entry["functionDeclarations"]
		if !ok {
			continue
		}
		switch t := raw.(type) {
		case []map[string]any:
			decls = append(decls, t...)
		case []any:
			for _, item := range t {
				if m, ok := item.(map[string]any); ok {
					decls = append(decls, m)
				}
			}
		}
	}
	return decls
}
