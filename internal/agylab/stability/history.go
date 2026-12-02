// SPDX-License-Identifier: MIT

package stability

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
)

const maxSessions = 100

var paraSplitRe = regexp.MustCompile(`\n\s*\n`)

// HistoryUpdate represents a system/tool availability delta injected at a fixed content index.
type HistoryUpdate struct {
	After int    `json:"after"`
	Text  string `json:"text"`
}

type continuityMark struct {
	Length int
	Key    string
}

type sessionState struct {
	Key          string
	BaseSys      map[string]any
	BaseParas    []string
	PendingSys   map[string]any
	PendingParas []string
	Opening      map[string]any
	LastSent     map[string]any
	LastUnavail  []string
	Updates      []HistoryUpdate
	Mark         continuityMark
}

// HistoryTracker stabilizes systemInstruction changes across turns per session.
type HistoryTracker struct {
	order    []string
	sessions map[string]*sessionState
}

// NewHistoryTracker creates an LRU-bounded (100) session history tracker.
func NewHistoryTracker() *HistoryTracker {
	return &HistoryTracker{
		sessions: make(map[string]*sessionState),
	}
}

// Reset clears all tracked session history states.
func (h *HistoryTracker) Reset() {
	h.order = nil
	h.sessions = make(map[string]*sessionState)
}

// Stabilize computes stabilized systemInstruction, optional trailing systemUpdate, and indexed historyUpdates.
func (h *HistoryTracker) Stabilize(
	key string,
	sys map[string]any,
	contents []map[string]any,
	unavailable []string,
	planMode bool,
) (outSys map[string]any, systemUpdate string, updates []HistoryUpdate) {
	if key == "" {
		return sys, "", nil
	}
	st := h.getOrCreate(key)
	// Continuity checkpoint: if contents before Mark.Length diverged (rewind/compaction), reset.
	if st.Mark.Length > 0 {
		if len(contents) < st.Mark.Length || contentsDigest(contents[:st.Mark.Length]) != st.Mark.Key {
			st.BaseSys = nil
			st.BaseParas = nil
			st.PendingSys = nil
			st.PendingParas = nil
			st.Opening = nil
			st.LastSent = nil
			st.LastUnavail = nil
			st.Updates = nil
			st.Mark = continuityMark{}
		}
	}
	defer func() {
		st.Mark = continuityMark{
			Length: len(contents),
			Key:    contentsDigest(contents),
		}
	}()

	paras := extractParagraphs(sys)
	if planMode || len(unavailable) > 0 {
		return h.stabilizePlanMode(st, sys, paras, len(contents), unavailable)
	}
	return h.stabilizeBaseMode(st, sys, paras)
}

func (h *HistoryTracker) stabilizeBaseMode(st *sessionState, sys map[string]any, paras []string) (map[string]any, string, []HistoryUpdate) {
	if st.BaseSys == nil {
		st.BaseSys = cloneMap(sys)
		st.BaseParas = paras
		return sys, "", nil
	}
	if reflect.DeepEqual(st.BaseParas, paras) {
		st.PendingSys = nil
		st.PendingParas = nil
		return cloneMap(st.BaseSys), "", nil
	}
	removed, added := diffParagraphs(st.BaseParas, paras)
	if len(st.BaseParas) > 0 && float64(len(removed)+len(added)) <= 0.5*float64(len(st.BaseParas)) {
		if st.PendingSys != nil && reflect.DeepEqual(st.PendingParas, paras) {
			// Repeated change: promote to new frozen base.
			st.BaseSys = cloneMap(sys)
			st.BaseParas = paras
			st.PendingSys = nil
			st.PendingParas = nil
			return sys, "", nil
		}
		st.PendingSys = cloneMap(sys)
		st.PendingParas = paras
		return cloneMap(st.BaseSys), formatSystemDiff(removed, added), nil
	}
	st.BaseSys = cloneMap(sys)
	st.BaseParas = paras
	st.PendingSys = nil
	st.PendingParas = nil
	return sys, "", nil
}

func (h *HistoryTracker) stabilizePlanMode(st *sessionState, sys map[string]any, paras []string, contentLen int, unavailable []string) (map[string]any, string, []HistoryUpdate) {
	if st.Opening == nil {
		st.Opening = cloneMap(sys)
		st.LastSent = cloneMap(sys)
		st.LastUnavail = append([]string(nil), unavailable...)
		if len(unavailable) > 0 {
			text := formatUnavailableNote(unavailable)
			st.Updates = append(st.Updates, HistoryUpdate{After: contentLen, Text: text})
		}
		return cloneMap(st.Opening), "", append([]HistoryUpdate(nil), st.Updates...)
	}
	var parts []string
	lastParas := extractParagraphs(st.LastSent)
	if !reflect.DeepEqual(lastParas, paras) {
		removed, added := diffParagraphs(lastParas, paras)
		if msg := formatSystemDiff(removed, added); msg != "" {
			parts = append(parts, msg)
		}
		st.LastSent = cloneMap(sys)
	}
	if !reflect.DeepEqual(st.LastUnavail, unavailable) {
		if len(unavailable) > 0 {
			parts = append(parts, formatUnavailableNote(unavailable))
		} else {
			parts = append(parts, "[System tool availability update]: All catalog tools are now available.")
		}
		st.LastUnavail = append([]string(nil), unavailable...)
	}
	if len(parts) > 0 {
		text := strings.Join(parts, "\n\n")
		if n := len(st.Updates); n > 0 && st.Updates[n-1].After == contentLen {
			st.Updates[n-1].Text = text
		} else {
			st.Updates = append(st.Updates, HistoryUpdate{After: contentLen, Text: text})
		}
	}
	return cloneMap(st.Opening), "", append([]HistoryUpdate(nil), st.Updates...)
}

func (h *HistoryTracker) getOrCreate(key string) *sessionState {
	if st, ok := h.sessions[key]; ok {
		return st
	}
	if len(h.order) >= maxSessions {
		evict := h.order[0]
		h.order = h.order[1:]
		delete(h.sessions, evict)
	}
	st := &sessionState{Key: key}
	h.sessions[key] = st
	h.order = append(h.order, key)
	return st
}

func splitParagraphs(text string) []string {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	raw := paraSplitRe.Split(text, -1)
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func extractParagraphs(sys map[string]any) []string {
	parts, ok := extractParts(sys)
	if !ok {
		return nil
	}
	var paras []string
	for _, p := range parts {
		if txt, ok := p["text"].(string); ok {
			paras = append(paras, splitParagraphs(txt)...)
		}
	}
	return paras
}

func diffParagraphs(base, cur []string) (removed, added []string) {
	prefix := 0
	for prefix < len(base) && prefix < len(cur) && base[prefix] == cur[prefix] {
		prefix++
	}
	baseEnd := len(base)
	curEnd := len(cur)
	for baseEnd > prefix && curEnd > prefix && base[baseEnd-1] == cur[curEnd-1] {
		baseEnd--
		curEnd--
	}
	return base[prefix:baseEnd], cur[prefix:curEnd]
}

func formatSystemDiff(removed, added []string) string {
	if len(removed) == 0 && len(added) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("[System instruction update]:")
	for _, r := range removed {
		b.WriteString("\n- ")
		b.WriteString(r)
	}
	for _, a := range added {
		b.WriteString("\n+ ")
		b.WriteString(a)
	}
	return b.String()
}

func formatUnavailableNote(unavailable []string) string {
	return "[System tool availability update]: The following tools are unavailable in this step and must not be called: " +
		strings.Join(unavailable, ", ")
}

func contentsDigest(contents []map[string]any) string {
	b, _ := json.Marshal(contents)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:16]
}
