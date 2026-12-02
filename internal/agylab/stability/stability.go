// SPDX-License-Identifier: MIT

package stability

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

const (
	CatalogFileName = "native-tool-catalog.json"
	ToolTTLDays     = 14
)

// CatalogEntry records a tool declaration and its last-seen timestamp.
type CatalogEntry struct {
	Declaration map[string]any `json:"declaration"`
	SeenAt      int64          `json:"seenAt"`
}

// ApplyOptions configures how PromptStability stabilizes a request.
type ApplyOptions struct {
	SessionID           string
	DescribeUnavailable bool
	PlanOnly            bool
}

// AppliedRequest holds the stabilized Gemini request and cache steering metadata.
type AppliedRequest struct {
	Request        map[string]any
	AllowedTools   []string
	Offered        map[string]bool
	SystemUpdate   string
	HistoryUpdates []HistoryUpdate
}

// PromptStability maintains a persistent append-only tool catalog and per-session prompt history.
type PromptStability struct {
	mu          sync.Mutex
	catalogPath string
	history     *HistoryTracker
	nowFunc     func() time.Time
}

// NewPromptStability initializes PromptStability backed by catalogPath (usually <stateDir>/native-tool-catalog.json).
func NewPromptStability(catalogPath string) *PromptStability {
	return &PromptStability{
		catalogPath: catalogPath,
		history:     NewHistoryTracker(),
		nowFunc:     time.Now,
	}
}

// LoadCatalog reads the persisted tool catalog (returns empty map if missing).
func (p *PromptStability) LoadCatalog() (map[string][]CatalogEntry, error) {
	if p.catalogPath == "" {
		return map[string][]CatalogEntry{}, nil
	}
	raw, err := os.ReadFile(p.catalogPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string][]CatalogEntry{}, nil
		}
		return nil, err
	}
	var cat map[string][]CatalogEntry
	if err := json.Unmarshal(raw, &cat); err != nil {
		return nil, err
	}
	if cat == nil {
		cat = map[string][]CatalogEntry{}
	}
	return cat, nil
}

// Reset clears the catalog file and in-memory history tracker.
func (p *PromptStability) Reset() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.history.Reset()
	if p.catalogPath == "" {
		return nil
	}
	return config.WithFileLock(p.catalogPath, func() error {
		err := os.Remove(p.catalogPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	})
}

// Apply stabilizes tool declaration ordering and system instruction prefix/history for stabilityID.
func (p *PromptStability) Apply(stabilityID string, req map[string]any, opts ApplyOptions) (AppliedRequest, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	cloned := cloneMap(req)
	rawTools := extractToolsSlice(cloned["tools"])
	incoming := extractToolDecls(rawTools)
	offered := make(map[string]bool, len(incoming))
	var offeredNames []string
	for _, d := range incoming {
		if name, _ := d["name"].(string); name != "" {
			offered[name] = true
			offeredNames = append(offeredNames, name)
		}
	}

	if opts.PlanOnly {
		planActive := offered["enter_plan_mode"] || offered["exit_plan_mode"]
		if !planActive || opts.SessionID == "" {
			return AppliedRequest{Request: cloned}, nil
		}
	}

	stableDecls, err := p.mergeCatalog(stabilityID, incoming)
	if err != nil {
		return AppliedRequest{}, err
	}

	if len(stableDecls) > 0 {
		wrapped := make([]any, 0, len(stableDecls))
		for _, d := range stableDecls {
			wrapped = append(wrapped, d)
		}
		cloned["tools"] = []map[string]any{{"functionDeclarations": wrapped}}
	}

	var unavailable []string
	if opts.DescribeUnavailable {
		for _, d := range stableDecls {
			name, _ := d["name"].(string)
			if name != "" && !offered[name] {
				unavailable = append(unavailable, name)
			}
		}
		// Strip allowedFunctionNames when narrating unavailable tools so full stable catalog stays cached.
		if tc, ok := cloned["toolConfig"].(map[string]any); ok {
			if fcc, ok := tc["functionCallingConfig"].(map[string]any); ok {
				delete(fcc, "allowedFunctionNames")
			}
		}
	}

	sys, _ := cloned["systemInstruction"].(map[string]any)
	contents := extractContentsSlice(cloned["contents"])
	if opts.SessionID != "" {
		planMode := opts.PlanOnly || opts.DescribeUnavailable
		sessionKey := stabilityID + "|" + opts.SessionID
		outSys, sysUpd, histUpd := p.history.Stabilize(sessionKey, sys, contents, unavailable, planMode)
		if outSys != nil {
			cloned["systemInstruction"] = outSys
		}
		return AppliedRequest{
			Request:        cloned,
			AllowedTools:   offeredNames,
			Offered:        offered,
			SystemUpdate:   sysUpd,
			HistoryUpdates: histUpd,
		}, nil
	}

	return AppliedRequest{
		Request:      cloned,
		AllowedTools: offeredNames,
		Offered:      offered,
	}, nil
}

func (p *PromptStability) mergeCatalog(stabilityID string, incoming []map[string]any) ([]map[string]any, error) {
	nowMs := p.nowFunc().UTC().UnixMilli()
	ttlMs := int64(ToolTTLDays) * 24 * 3600 * 1000
	dayMs := int64(24 * 3600 * 1000)

	var result []map[string]any
	mergeFn := func() error {
		cat, err := p.LoadCatalog()
		if err != nil {
			return err
		}
		entries := cat[stabilityID]
		// Prune expired entries > 14 days
		kept := make([]CatalogEntry, 0, len(entries))
		byName := make(map[string]int, len(entries))
		changed := false
		for _, e := range entries {
			if nowMs-e.SeenAt > ttlMs {
				changed = true
				continue
			}
			name, _ := e.Declaration["name"].(string)
			if name == "" {
				continue
			}
			byName[name] = len(kept)
			kept = append(kept, e)
		}
		for _, decl := range incoming {
			name, _ := decl["name"].(string)
			if name == "" {
				continue
			}
			if idx, ok := byName[name]; ok {
				if !reflect.DeepEqual(kept[idx].Declaration, decl) {
					kept[idx].Declaration = cloneMap(decl)
					kept[idx].SeenAt = nowMs
					changed = true
				} else if nowMs-kept[idx].SeenAt >= dayMs {
					kept[idx].SeenAt = nowMs
					changed = true
				}
			} else {
				byName[name] = len(kept)
				kept = append(kept, CatalogEntry{
					Declaration: cloneMap(decl),
					SeenAt:      nowMs,
				})
				changed = true
			}
		}
		result = make([]map[string]any, 0, len(kept))
		for _, e := range kept {
			result = append(result, cloneMap(e.Declaration))
		}
		if changed && p.catalogPath != "" {
			cat[stabilityID] = kept
			if err := config.EnsureDir(filepath.Dir(p.catalogPath)); err != nil {
				return err
			}
			b, err := json.MarshalIndent(cat, "", "  ")
			if err != nil {
				return err
			}
			return config.AtomicWriteFile(p.catalogPath, append(b, '\n'), 0o600)
		}
		return nil
	}

	if p.catalogPath == "" {
		if err := mergeFn(); err != nil {
			return nil, err
		}
		return result, nil
	}
	if err := config.WithFileLock(p.catalogPath, mergeFn); err != nil {
		return nil, err
	}
	return result, nil
}

func extractToolsSlice(v any) []map[string]any {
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

func extractContentsSlice(v any) []map[string]any {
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

func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	var cp map[string]any
	_ = json.Unmarshal(b, &cp)
	return cp
}
