// SPDX-License-Identifier: MIT

// Package proxy implements the local Gemini REST loopback runtime and the Cloud Code
// pass-through/rewriting HTTP proxy for agy CLI.
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mandiant/GoReSym/internal/agylab/config"
	"github.com/mandiant/GoReSym/internal/agylab/inventory"
	"github.com/mandiant/GoReSym/internal/agylab/stability"
	"github.com/mandiant/GoReSym/internal/agylab/wire"
)

const (
	ModelPrefix         = "agy-ext-"
	DefaultContext      = 512_000
	DefaultOutputTokens = 32_768
	GPTOutputTokens     = 128_000
	HostOutputReserve   = 40_000
	SlotFirst           = 1200
	SlotLast            = 1650
)

var (
	gpt5PlusRe    = regexp.MustCompile(`(?i)^gpt-([5-9]|\d{2,})`)
	placeholderRe = regexp.MustCompile(`^MODEL_PLACEHOLDER_M(\d+)$`)
	aicodeFlags   = map[string]bool{
		"use-aicode-mendel":                  true,
		"shadow-call-aicode-mendel":          true,
		"use-aicode-jetski-endpoint":         true,
		"use-aicode-preprod-endpoint":        true,
		"enable-inference-traffic-migration": true,
		"shadow-call-aicode-models":          true,
	}
)

// TokenProvider resolves runtime API keys / subscription tokens for a connection.
type TokenProvider interface {
	ListConnections() []config.Connection
	GetAPIKey(ctx context.Context, conn config.Connection) (string, error)
}

// EnvTokenProvider resolves API keys from process environment variables.
type EnvTokenProvider struct {
	Conns       []config.Connection
	ChatGPTToken func(ctx context.Context) (string, error)
}

func (e *EnvTokenProvider) ListConnections() []config.Connection {
	return append([]config.Connection(nil), e.Conns...)
}

func (e *EnvTokenProvider) GetAPIKey(ctx context.Context, conn config.Connection) (string, error) {
	if conn.Auth == "chatgpt" {
		if e.ChatGPTToken == nil {
			return "", errors.New("ChatGPT subscription not signed in")
		}
		return e.ChatGPTToken(ctx)
	}
	if conn.APIKeyEnv == "" {
		return "", nil
	}
	val := os.Getenv(conn.APIKeyEnv)
	if val == "" {
		return "", fmt.Errorf("missing environment variable %s for connection %s", conn.APIKeyEnv, conn.ID)
	}
	return val, nil
}

// ModelVariant represents one selectable model variant exposed to agy CLI.
type ModelVariant struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	ConnectionID  string `json:"connectionId"`
	ContextTokens int    `json:"contextTokens"`
	OutputTokens  int    `json:"outputTokens"`
	Effort        string `json:"effort,omitempty"`
	ServiceTier   string `json:"serviceTier,omitempty"`
}

// VariantsFor expands a Connection into effort/speed variants matching agy-lab native-models.cjs.
func VariantsFor(conn config.Connection) []ModelVariant {
	group := ModelPrefix + strings.ReplaceAll(conn.ID, "-", "")
	if len(group) > len(ModelPrefix)+12 {
		group = group[:len(ModelPrefix)+12]
	}
	label := conn.Label
	if label == "" {
		host := "chatgpt"
		if conn.Auth != "chatgpt" {
			if u, err := url.Parse(conn.BaseURL); err == nil && u.Host != "" {
				host = u.Host
			}
		} else {
			host = "ChatGPT Subscription"
		}
		label = conn.Model + " · " + host
	}
	ctxTok := conn.ContextTokens
	if ctxTok <= 0 {
		ctxTok = DefaultContext
	}
	outTok := DefaultOutputTokens
	if gpt5PlusRe.MatchString(conn.Model) {
		outTok = GPTOutputTokens
	}
	if ctxTok/2 < outTok {
		outTok = ctxTok / 2
	}
	efforts := conn.EffortOverride
	if len(efforts) == 0 {
		efforts = conn.ReasoningEfforts
	}
	if len(efforts) == 0 && gpt5PlusRe.MatchString(conn.Model) {
		efforts = []string{"low", "medium", "high"}
	}

	makeFamily := func(gID, lbl, tier string) []ModelVariant {
		if len(efforts) == 0 {
			return []ModelVariant{{
				ID: gID, Label: lbl, ConnectionID: conn.ID,
				ContextTokens: ctxTok, OutputTokens: outTok, ServiceTier: tier,
			}}
		}
		out := make([]ModelVariant, 0, len(efforts))
		for _, eff := range efforts {
			out = append(out, ModelVariant{
				ID:            gID + "-" + eff,
				Label:         fmt.Sprintf("%s (%s)", lbl, titleWord(eff)),
				ConnectionID:  conn.ID,
				ContextTokens: ctxTok,
				OutputTokens:  outTok,
				Effort:        eff,
				ServiceTier:   tier,
			})
		}
		return out
	}

	out := makeFamily(group, label, "")
	if conn.Auth == "chatgpt" {
		if conn.FastMode {
			out = append(out, makeFamily(group+"-fast", label+" Fast", "fast")...)
		}
		if conn.UltraFastMode {
			out = append(out, makeFamily(group+"-ultrafast", label+" Ultra Fast", "ultrafast")...)
		}
	}
	return out
}

// ResolveVariant finds a variant by ID across connections.
func ResolveVariant(modelID string, conns []config.Connection) (ModelVariant, config.Connection, bool) {
	if !strings.HasPrefix(modelID, ModelPrefix) {
		return ModelVariant{}, config.Connection{}, false
	}
	for _, c := range conns {
		for _, v := range VariantsFor(c) {
			if v.ID == modelID {
				return v, c, true
			}
		}
	}
	return ModelVariant{}, config.Connection{}, false
}

// SlotTable persists model ID -> MODEL_PLACEHOLDER_M* assignments in native-model-slots.json.
type SlotTable struct {
	file  string
	slots map[string]int
}

// NewSlotTable loads or initializes a SlotTable backed by file.
func NewSlotTable(file string) *SlotTable {
	st := &SlotTable{file: file, slots: map[string]int{}}
	if file != "" {
		if raw, err := os.ReadFile(file); err == nil {
			_ = json.Unmarshal(raw, &st.slots)
		}
	}
	return st
}

// Assign allocates persistent placeholder numbers in [1200, 1650] avoiding reserved official slots.
func (s *SlotTable) Assign(ids []string, reserved map[int]bool) map[string]int {
	taken := map[int]bool{}
	for k := range reserved {
		taken[k] = true
	}
	next := map[string]int{}
	changed := false
	for _, id := range ids {
		slot, ok := s.slots[id]
		if !ok || taken[slot] {
			continue
		}
		next[id] = slot
		taken[slot] = true
	}
	free := SlotFirst
	for _, id := range ids {
		if _, ok := next[id]; ok {
			continue
		}
		for taken[free] {
			free++
		}
		if free > SlotLast {
			break
		}
		next[id] = free
		taken[free] = true
		free++
		changed = true
	}
	if len(next) != len(s.slots) {
		changed = true
	}
	if changed && s.file != "" {
		if b, err := json.MarshalIndent(next, "", "  "); err == nil {
			_ = config.AtomicWriteFile(s.file, append(b, '\n'), 0o600)
		}
	}
	s.slots = next
	return next
}

// InjectCatalogue adds Lab model variants into a Cloud Code fetchAvailableModels response.
func InjectCatalogue(cat map[string]any, conns []config.Connection, slots *SlotTable) map[string]any {
	if cat == nil {
		cat = map[string]any{}
	}
	official, _ := cat["models"].(map[string]any)
	if official == nil {
		official = map[string]any{}
	}
	reserved := map[int]bool{}
	for _, raw := range official {
		if m, ok := raw.(map[string]any); ok {
			if ms, _ := m["model"].(string); ms != "" {
				if match := placeholderRe.FindStringSubmatch(ms); len(match) == 2 {
					if n, err := strconv.Atoi(match[1]); err == nil {
						reserved[n] = true
					}
				}
			}
		}
	}

	var allVariants []ModelVariant
	for _, c := range conns {
		for _, v := range VariantsFor(c) {
			if _, clash := official[v.ID]; !clash {
				allVariants = append(allVariants, v)
			}
		}
	}
	if len(allVariants) == 0 {
		return cat
	}
	ids := make([]string, len(allVariants))
	for i, v := range allVariants {
		ids[i] = v.ID
	}
	assigned := slots.Assign(ids, reserved)

	modelsCopy := make(map[string]any, len(official)+len(allVariants))
	for k, v := range official {
		modelsCopy[k] = v
	}
	var injectedIDs []string
	for _, v := range allVariants {
		slot, ok := assigned[v.ID]
		if !ok {
			continue
		}
		injectedIDs = append(injectedIDs, v.ID)
		maxReserve := v.OutputTokens
		if HostOutputReserve > maxReserve {
			maxReserve = HostOutputReserve
		}
		modelsCopy[v.ID] = map[string]any{
			"displayName":      v.Label,
			"model":            fmt.Sprintf("MODEL_PLACEHOLDER_M%d", slot),
			"apiProvider":      "API_PROVIDER_GOOGLE_GEMINI",
			"modelProvider":    "MODEL_PROVIDER_GOOGLE",
			"supportsImages":   false,
			"supportsThinking": v.Effort != "",
			"recommended":      true,
			"maxTokens":        v.ContextTokens + maxReserve,
			"maxOutputTokens":  v.OutputTokens,
			"quotaInfo":        map[string]any{"remainingFraction": 1},
		}
	}
	cat["models"] = modelsCopy

	if sorts, ok := cat["agentModelSorts"].([]any); ok && len(sorts) > 0 {
		for _, s := range sorts {
			sm, ok := s.(map[string]any)
			if !ok {
				continue
			}
			groups, _ := sm["groups"].([]any)
			if len(groups) == 0 {
				continue
			}
			first, ok := groups[0].(map[string]any)
			if !ok {
				continue
			}
			existing, _ := first["modelIds"].([]any)
			for _, id := range injectedIDs {
				existing = append(existing, id)
			}
			first["modelIds"] = existing
		}
	}
	return cat
}

// RewriteExperiments disables 6 AICode routing flags and injects Lab models into orchestrator-model-roles.
func RewriteExperiments(doc map[string]any, conns []config.Connection) map[string]any {
	if doc == nil {
		return nil
	}
	var variantIDs []string
	for _, c := range conns {
		for _, v := range VariantsFor(c) {
			variantIDs = append(variantIDs, v.ID)
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case []any:
			for _, item := range t {
				walk(item)
			}
		case map[string]any:
			if name, _ := t["name"].(string); name != "" {
				if aicodeFlags[name] {
					t["boolValue"] = false
				}
				if name == "orchestrator-model-roles" && len(variantIDs) > 0 {
					if strVal, ok := t["stringValue"].(string); ok && strings.HasPrefix(strings.TrimSpace(strVal), "{") {
						var roles map[string]any
						if json.Unmarshal([]byte(strVal), &roles) == nil {
							for _, key := range []string{"orchestrators", "executors"} {
								arr, _ := roles[key].([]any)
								seen := map[string]bool{}
								for _, x := range arr {
									if s, ok := x.(string); ok {
										seen[s] = true
									}
								}
								for _, id := range variantIDs {
									if !seen[id] {
										arr = append(arr, id)
									}
								}
								roles[key] = arr
							}
							if b, err := json.Marshal(roles); err == nil {
								t["stringValue"] = string(b)
							}
						}
					}
				}
			}
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(doc)
	return doc
}

func titleWord(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func executeExternalRoute(
	ctx context.Context,
	provider TokenProvider,
	sigs *wire.SignatureStore,
	stab *stability.PromptStability,
	inv *inventory.Recorder,
	modelID string,
	reqEnvelope map[string]any,
	rawURL string,
	geminiRest bool,
	cacheSessionID string,
	writeSSE func(payload any) error,
) (failed bool, errMsg string) {
	variant, conn, ok := ResolveVariant(modelID, provider.ListConnections())
	if !ok {
		return true, fmt.Sprintf("unknown external model %q", modelID)
	}
	apiKey, err := provider.GetAPIKey(ctx, conn)
	if err != nil {
		return true, err.Error()
	}
	innerReq, _ := reqEnvelope["request"].(map[string]any)
	if innerReq == nil {
		innerReq = reqEnvelope
	}
	sessionID := cacheSessionID
	if !geminiRest {
		if sid, _ := innerReq["sessionId"].(string); sid != "" {
			sessionID = sid
		}
	}
	stabilityID := conn.ID
	if geminiRest {
		stabilityID = "cli:" + conn.ID
	}

	origSession, _ := innerReq["sessionId"].(string)
	sigSession := sigs.Track(conn.ID, origSession, geminiRest, innerReq["contents"])

	cacheKey := "agy-lab-" + stability.Digest(conn.ID, conn.Model)
	cacheSession := ""
	if sessionID != "" {
		cacheSession = "agy-lab-" + stability.Digest(conn.ID, conn.Model, sessionID)
	}

	var prepared stability.AppliedRequest
	subscription := conn.Auth == "chatgpt"
	serverLimits := !subscription && wire.IsOfficialOpenAI(conn) && wire.UsesResponses(conn, innerReq, variant.Effort)
	if stab != nil && (serverLimits || len(sliceMaps(innerReq["tools"])) > 0) {
		prepared, err = stab.Apply(stabilityID, innerReq, stability.ApplyOptions{
			SessionID:           sessionID,
			DescribeUnavailable: !serverLimits,
			PlanOnly:            subscription,
		})
		if err != nil {
			return true, err.Error()
		}
	} else {
		prepared = stability.AppliedRequest{Request: innerReq}
	}

	shape := stability.ComputePrefixShape(
		asMap(prepared.Request["systemInstruction"]),
		sliceMaps(prepared.Request["tools"]),
	)
	reqType, _ := reqEnvelope["requestType"].(string)
	detail := inventory.CallDetail{
		RequestType:          reqType,
		UserTurns:            countUserTurns(prepared.Request["contents"]),
		SystemUpdate:         prepared.SystemUpdate != "",
		RequestedServiceTier: variant.ServiceTier,
	}
	if sessionID != "" {
		detail.Session = stability.Digest(sessionID)[:8]
	}

	var allowedTools []string
	if serverLimits {
		allowedTools = prepared.AllowedTools
	}
	cacheHints := wire.CacheHints{
		Key:            cacheKey,
		Session:        cacheSession,
		AllowedTools:   allowedTools,
		SystemUpdate:   prepared.SystemUpdate,
		HistoryUpdates: prepared.HistoryUpdates,
	}

	currentReq := prepared.Request
	for cont := 0; ; cont++ {
		screener := wire.NewReplyScreener(prepared.Offered)
		res, genErr := wire.Generate(ctx, nil, wire.GenerateOptions{
			Connection:      conn,
			APIKey:          apiKey,
			Request:         currentReq,
			ReasoningEffort: variant.Effort,
			ServiceTier:     variant.ServiceTier,
			Cache:           cacheHints,
			OnChunk: func(chunk map[string]any) error {
				screened := screener.Screen(chunk)
				if screened == nil {
					return nil
				}
				if u, ok := screened["usageMetadata"].(map[string]any); ok {
					detail.PromptTokens = int64Field(u["promptTokenCount"])
					detail.CachedTokens = int64Field(u["cachedContentTokenCount"])
				}
				for _, cand := range sliceMaps(screened["candidates"]) {
					if content, ok := cand["content"].(map[string]any); ok {
						parts := sliceMaps(content["parts"])
						sigSession.Conceal(parts)
						if len(parts) > 0 {
							content["parts"] = parts
						}
					}
				}
				if geminiRest {
					return writeSSE(screened)
				}
				return writeSSE(map[string]any{"response": screened})
			},
		})
		detail.CacheWriteTokens = res.CacheWriteTokens
		detail.ServiceTier = res.ServiceTier
		if genErr != nil {
			detail.Failed = true
			if inv != nil {
				inv.RecordExternalCall(rawURL, modelID, detail, shape)
			}
			return true, genErr.Error()
		}
		if len(screener.Rejected) == 0 {
			break
		}
		detail.UnofferedCalls += len(screener.Rejected)
		if cont == wire.MaxContinuations {
			detail.Failed = true
			if inv != nil {
				inv.RecordExternalCall(rawURL, modelID, detail, shape)
			}
			return true, "model repeatedly called unoffered tools"
		}
		currentReq = screener.Continued(currentReq)
	}
	if inv != nil {
		inv.RecordExternalCall(rawURL, modelID, detail, shape)
	}
	return false, ""
}

func countUserTurns(contentsRaw any) int {
	n := 0
	for _, c := range sliceMaps(contentsRaw) {
		if role, _ := c["role"].(string); role == "user" {
			for _, p := range sliceMaps(c["parts"]) {
				if _, ok := p["text"].(string); ok {
					n++
					break
				}
			}
		}
	}
	return n
}

func sliceMaps(v any) []map[string]any {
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

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func int64Field(v any) int64 {
	switch t := v.(type) {
	case int64:
		return t
	case int:
		return int64(t)
	case float64:
		return int64(t)
	default:
		return 0
	}
}

func sortStringsCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
