// SPDX-License-Identifier: MIT

// Package contextspeed implements a Go terminal statusline and live monitor
// replicating agy-lab's agy-context-speed sidecar using local CLI SQLite/transcript data.
package contextspeed

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mandiant/GoReSym/internal/agylab/config"
	"github.com/mandiant/GoReSym/internal/agylab/proto"
)

const (
	SpeedSampleWindow        = 20
	MinSpeedDurationSeconds  = 0.5
	MinShortDurationSeconds  = 0.1
	MinDecodeDurationSeconds = 0.1
	MaxDecodeSpeedTPS        = 10000.0
	MaxTranscriptTailBytes   = 8 * 1024 * 1024
)

// LimitTiers mirrors agy-context-speed preset ceiling cycle.
var LimitTiers = []int{256_000, 512_000, 1_000_000}

// StdinStatusData models the JSON payload piped by `agy` to its statusLine command.
type StdinStatusData struct {
	ConversationID string `json:"conversation_id"`
	SessionID      string `json:"session_id"`
	TranscriptPath string `json:"transcript_path"`
	Cwd            string `json:"cwd"`
	Model          any    `json:"model"`
	AgentState     any    `json:"agent_state"`
	Workspace      *struct {
		CurrentDir string `json:"current_dir"`
		ProjectDir string `json:"project_dir"`
	} `json:"workspace"`
	ContextWindow *struct {
		UsedPercentage      float64 `json:"used_percentage"`
		RemainingPercentage float64 `json:"remaining_percentage"`
		ContextWindowSize   int     `json:"context_window_size"`
		TotalInputTokens    int64   `json:"total_input_tokens"`
		TotalOutputTokens   int64   `json:"total_output_tokens"`
		CurrentUsage        *struct {
			InputTokens              int64 `json:"input_tokens"`
			OutputTokens             int64 `json:"output_tokens"`
			CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
			CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
		} `json:"current_usage"`
	} `json:"context_window"`
}

// TurnMetric holds per-generation telemetry extracted from SQLite or transcript.jsonl.
type TurnMetric struct {
	When            time.Time `json:"when"`
	SessionID       string    `json:"sessionId"`
	Model           string    `json:"model"`
	Pool            string    `json:"pool"` // "gemini", "claude", "thirdparty", "other"
	InputTokens     int64     `json:"inputTokens"`
	CacheReadTokens int64     `json:"cacheReadTokens"`
	OutputTokens    int64     `json:"outputTokens"`
	ThinkingTokens  int64     `json:"thinkingTokens"`
	ResponseTokens  int64     `json:"responseTokens"`
	ContextUsed     int64     `json:"contextUsed"`
	MaxContext      int       `json:"maxContext"`
	TTFTSeconds     float64   `json:"ttftSeconds,omitempty"`
	StreamSeconds   float64   `json:"streamSeconds,omitempty"`
	DecodeTPS       float64   `json:"decodeTps,omitempty"`
	Mode            string    `json:"mode"` // "streaming" or "effective"
}

// ModelSummary aggregates usage & speed per model.
type ModelSummary struct {
	Model        string  `json:"model"`
	Pool         string  `json:"pool"`
	Calls        int     `json:"calls"`
	InputTokens  int64   `json:"inputTokens"`
	CachedTokens int64   `json:"cachedTokens"`
	OutputTokens int64   `json:"outputTokens"`
	CacheHitRate float64 `json:"cacheHitRate"`
	AvgTPS       float64 `json:"avgTps"`
}

// PoolQuota summarizes rolling 5h / 7d activity for a quota pool.
type PoolQuota struct {
	Pool         string `json:"pool"`
	Calls5h      int    `json:"calls5h"`
	Output5h     int64  `json:"output5h"`
	Calls7d      int    `json:"calls7d"`
	Output7d     int64  `json:"output7d"`
	Input7d      int64  `json:"input7d"`
	Cached7d     int64  `json:"cached7d"`
	WindowActive bool   `json:"windowActive"`
}

// Snapshot is the complete telemetry snapshot rendered by statusline or monitor.
type Snapshot struct {
	ConversationID  string         `json:"conversationId"`
	Title           string         `json:"title,omitempty"`
	ActiveModel     string         `json:"activeModel,omitempty"`
	Status          string         `json:"status,omitempty"`
	RunningSessions int            `json:"runningSessions"`
	TPS             float64        `json:"tps"`
	LastTPS         float64        `json:"lastTps"`
	SpeedMode       string         `json:"speedMode"`
	TTFTSeconds     float64        `json:"ttftSeconds"`
	TTFTMedian      float64        `json:"ttftMedianSeconds"`
	ContextUsed     int64          `json:"contextUsed"`
	ContextCap      int            `json:"contextCap"`
	ContextAvail    int64          `json:"contextAvail"`
	ContextPercent  float64        `json:"contextPercent"`
	CeilingSource   string         `json:"ceilingSource"` // "session" or "configured"
	TotalInput      int64          `json:"totalInput"`
	TotalCached     int64          `json:"totalCached"`
	TotalOutput     int64          `json:"totalOutput"`
	TotalThinking   int64          `json:"totalThinking"`
	CacheHitRate    float64        `json:"cacheHitRate"`
	RecentTurns     []TurnMetric   `json:"recentTurns,omitempty"`
	Models          []ModelSummary `json:"models,omitempty"`
	QuotaPools      []PoolQuota    `json:"quotaPools,omitempty"`
	GeneratedAt     time.Time      `json:"generatedAt"`
}

type panelSettings struct {
	LimitTierIndex int `json:"limitTierIndex"`
}

// ReadStdinWithTimeout reads StatusLineData JSON from r if not a TTY within timeout.
func ReadStdinWithTimeout(r io.Reader, isTTY bool, timeout time.Duration) *StdinStatusData {
	if isTTY || r == nil {
		return nil
	}
	ch := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(io.LimitReader(r, 1<<20))
		ch <- b
	}()
	select {
	case b := <-ch:
		b = []byte(strings.TrimSpace(string(b)))
		if len(b) == 0 {
			return nil
		}
		var d StdinStatusData
		if json.Unmarshal(b, &d) != nil {
			return nil
		}
		return &d
	case <-time.After(timeout):
		return nil
	}
}

// CycleConfiguredLimit advances the preset limit tier (256K -> 512K -> 1M -> 256K) in stateDir.
func CycleConfiguredLimit(stateDir string) (int, error) {
	cfgPath := filepath.Join(stateDir, "context-speed-settings.json")
	var ps panelSettings
	if raw, err := os.ReadFile(cfgPath); err == nil {
		_ = json.Unmarshal(raw, &ps)
	}
	ps.LimitTierIndex = (ps.LimitTierIndex + 1) % len(LimitTiers)
	b, _ := json.MarshalIndent(ps, "", "  ")
	if err := config.AtomicWriteFile(cfgPath, append(b, '\n'), 0o600); err != nil {
		return 0, err
	}
	return LimitTiers[ps.LimitTierIndex], nil
}

func configuredLimit(stateDir string) int {
	if stateDir == "" {
		return LimitTiers[0]
	}
	raw, err := os.ReadFile(filepath.Join(stateDir, "context-speed-settings.json"))
	if err != nil {
		return LimitTiers[0]
	}
	var ps panelSettings
	if json.Unmarshal(raw, &ps) != nil || ps.LimitTierIndex < 0 || ps.LimitTierIndex >= len(LimitTiers) {
		return LimitTiers[0]
	}
	return LimitTiers[ps.LimitTierIndex]
}

// Collect gathers telemetry for a specific conversation (or latest active/modified session).
func Collect(ctx context.Context, profileDir, stateDir, convID string, stdin *StdinStatusData, now time.Time) (*Snapshot, error) {
	if profileDir == "" {
		profileDir = config.DefaultCLIGeminiRoot()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	snap := &Snapshot{
		GeneratedAt: now,
		ContextCap:  configuredLimit(stateDir),
	}
	if stdin != nil {
		if convID == "" {
			convID = strings.ToLower(strings.TrimSpace(firstNonEmpty(stdin.ConversationID, stdin.SessionID)))
		}
		if m := extractStdinModel(stdin.Model); m != "" {
			snap.ActiveModel = m
		}
		if s, ok := stdin.AgentState.(string); ok && s != "" {
			snap.Status = s
		}
		if cw := stdin.ContextWindow; cw != nil {
			if cw.ContextWindowSize > 0 {
				snap.ContextCap = cw.ContextWindowSize
				snap.CeilingSource = "session"
			}
			if cw.CurrentUsage != nil {
				used := cw.CurrentUsage.InputTokens + cw.CurrentUsage.CacheReadInputTokens + cw.CurrentUsage.CacheCreationInputTokens
				if used > 0 {
					snap.ContextUsed = used
				}
			}
			if cw.UsedPercentage > 0 {
				snap.ContextPercent = cw.UsedPercentage
				if snap.ContextUsed == 0 && snap.ContextCap > 0 {
					snap.ContextUsed = int64(math.Round(cw.UsedPercentage / 100.0 * float64(snap.ContextCap)))
				}
			}
			snap.TotalInput = cw.TotalInputTokens
			snap.TotalOutput = cw.TotalOutputTokens
		}
	}

	summariesDB := filepath.Join(profileDir, "conversation_summaries.db")
	var allSessions []sessionSummary
	if _, err := proto.CheckNonSymlinkRegular(summariesDB); err == nil {
		allSessions, _ = readSummaries(ctx, summariesDB)
	}
	for _, s := range allSessions {
		if s.Status == "CASCADE_RUN_STATUS_RUNNING" && now.Sub(s.LastModified) <= 10*time.Minute {
			snap.RunningSessions++
		}
	}
	if convID == "" && len(allSessions) > 0 {
		convID = allSessions[0].ID
	}
	for _, s := range allSessions {
		if s.ID == convID {
			snap.Title = s.Title
			if snap.Status == "" {
				snap.Status = s.Status
			}
			break
		}
	}
	snap.ConversationID = convID

	// Read turns for selected conversation from SQLite gen_metadata or transcript.jsonl.
	var turns []TurnMetric
	if convID != "" && !strings.ContainsAny(convID, "/\\\x00") && !strings.Contains(convID, "..") {
		convDB := filepath.Join(profileDir, "conversations", convID+".db")
		if _, err := proto.CheckNonSymlinkRegular(convDB); err == nil {
			if dbTurns, err := readConversationDBTurns(ctx, convDB, convID); err == nil {
				turns = dbTurns
			}
		}
		if len(turns) == 0 {
			tp := filepath.Join(profileDir, "brain", convID, ".system_generated", "logs", "transcript.jsonl")
			if stdin != nil && stdin.TranscriptPath != "" {
				tp = stdin.TranscriptPath
			}
			if trTurns, err := readTranscriptTurns(tp, convID); err == nil {
				turns = trTurns
			}
		}
	}

	aggregateSessionTurns(snap, turns, stateDir)

	// Aggregate 5h/7d quota pools across recent sessions (up to 25 most recent).
	var poolTurns []TurnMetric
	limit := 25
	if len(allSessions) < limit {
		limit = len(allSessions)
	}
	cutoff7d := now.Add(-7 * 24 * time.Hour)
	for i := 0; i < limit; i++ {
		s := allSessions[i]
		if !s.LastModified.IsZero() && s.LastModified.Before(cutoff7d) {
			continue
		}
		if s.ID == convID && len(turns) > 0 {
			poolTurns = append(poolTurns, turns...)
			continue
		}
		dbPath := filepath.Join(profileDir, "conversations", s.ID+".db")
		if _, err := proto.CheckNonSymlinkRegular(dbPath); err == nil {
			if t, err := readConversationDBTurns(ctx, dbPath, s.ID); err == nil {
				poolTurns = append(poolTurns, t...)
				continue
			}
		}
		tp := filepath.Join(profileDir, "brain", s.ID, ".system_generated", "logs", "transcript.jsonl")
		if t, err := readTranscriptTurns(tp, s.ID); err == nil {
			poolTurns = append(poolTurns, t...)
		}
	}
	if len(poolTurns) == 0 && len(turns) > 0 {
		poolTurns = turns
	}
	snap.QuotaPools = computeQuotaPools(poolTurns, now)
	return snap, nil
}

type sessionSummary struct {
	ID           string
	Title        string
	Status       string
	LastModified time.Time
}

func readSummaries(ctx context.Context, dbPath string) ([]sessionSummary, error) {
	rows, err := proto.QuerySQLiteJSON(ctx, dbPath,
		`SELECT conversation_id, title, status, last_modified_time FROM conversation_summaries ORDER BY last_modified_time DESC LIMIT 100;`)
	if err != nil {
		return nil, err
	}
	out := make([]sessionSummary, 0, len(rows))
	for _, r := range rows {
		id := strings.ToLower(strings.TrimSpace(proto.StringVal(r, "conversation_id")))
		if id == "" {
			continue
		}
		ts, _ := parseFlexibleTime(proto.StringVal(r, "last_modified_time"))
		out = append(out, sessionSummary{
			ID:           id,
			Title:        strings.TrimSpace(proto.StringVal(r, "title")),
			Status:       strings.TrimSpace(proto.StringVal(r, "status")),
			LastModified: ts,
		})
	}
	return out, nil
}

func readConversationDBTurns(ctx context.Context, dbPath, convID string) ([]TurnMetric, error) {
	// Map step_index -> timestamp from steps metadata.
	stepTimes := map[int]time.Time{}
	stepRows, err := proto.QuerySQLiteJSON(ctx, dbPath, `SELECT idx, hex(metadata) AS meta_hex FROM steps ORDER BY idx ASC;`)
	if err == nil {
		for _, r := range stepRows {
			idx, ok := proto.Int64Val(r, "idx")
			if !ok {
				continue
			}
			b, err := proto.DecodeHexBlob(r["meta_hex"])
			if err != nil || len(b) == 0 {
				continue
			}
			fields, err := proto.ReadFields(b)
			if err != nil {
				continue
			}
			for _, fn := range []int{8, 7, 1} {
				if raw, ok := proto.LastBytes(fields, fn); ok {
					if ts, okTS, _ := proto.DecodeTimestamp(raw); okTS {
						stepTimes[int(idx)] = ts
						break
					}
				}
			}
		}
	}

	genRows, err := proto.QuerySQLiteJSON(ctx, dbPath, `SELECT idx, hex(data) AS data_hex FROM gen_metadata ORDER BY idx ASC;`)
	if err != nil {
		return nil, err
	}
	var turns []TurnMetric
	var prevTime time.Time
	for _, r := range genRows {
		b, err := proto.DecodeHexBlob(r["data_hex"])
		if err != nil || len(b) == 0 {
			continue
		}
		tm, ok := decodeGenMetadata(b, convID)
		if !ok {
			continue
		}
		// Match earliest step index timestamp if available.
		if idxList := decodeStepIndices(b); len(idxList) > 0 {
			for _, si := range idxList {
				if ts, exists := stepTimes[si]; exists {
					tm.When = ts
					break
				}
			}
		}
		if tm.DecodeTPS == 0 && tm.OutputTokens > 0 && !tm.When.IsZero() && !prevTime.IsZero() {
			dt := tm.When.Sub(prevTime).Seconds()
			if dt >= 2.0 && dt <= 600.0 {
				tm.DecodeTPS = float64(tm.OutputTokens) / dt
				tm.Mode = "effective"
			}
		}
		if !tm.When.IsZero() {
			prevTime = tm.When
		}
		turns = append(turns, tm)
	}
	return turns, nil
}

func decodeStepIndices(data []byte) []int {
	fields, err := proto.ReadFields(data)
	if err != nil {
		return nil
	}
	var out []int
	for _, f := range fields {
		if f.Number != 2 {
			continue
		}
		if f.Wire == proto.WireVarint {
			out = append(out, int(f.Varint))
		} else if f.Wire == proto.WireBytes {
			// Packed repeated varint
			off := 0
			for off < len(f.Bytes) {
				v, n := readUvarint(f.Bytes[off:])
				if n <= 0 {
					break
				}
				off += n
				out = append(out, int(v))
			}
		}
	}
	return out
}

func readUvarint(b []byte) (uint64, int) {
	var x uint64
	var s uint
	for i, c := range b {
		if i == 10 {
			return 0, 0
		}
		if c < 0x80 {
			if i == 9 && c > 1 {
				return 0, 0
			}
			return x | uint64(c)<<s, i + 1
		}
		x |= uint64(c&0x7f) << s
		s += 7
	}
	return 0, 0
}

func decodeGenMetadata(data []byte, convID string) (TurnMetric, bool) {
	fields, err := proto.ReadFields(data)
	if err != nil {
		return TurnMetric{}, false
	}
	chatRaw, ok := proto.LastBytes(fields, 1)
	if !ok {
		return TurnMetric{}, false
	}
	cf, err := proto.ReadFields(chatRaw)
	if err != nil {
		return TurnMetric{}, false
	}
	tm := TurnMetric{SessionID: convID, Mode: "streaming"}

	// ExtraMeta map<string,string> field 20
	extra := map[string]string{}
	for _, f := range cf {
		if f.Number == 20 && f.Wire == proto.WireBytes {
			if k, v, err := proto.DecodeMapEntry(f.Bytes); err == nil && k != "" {
				extra[k] = v
			}
		}
	}
	if cid := strings.ToLower(strings.TrimSpace(extra["cascade_id"])); cid != "" && convID != "" && cid != convID {
		return TurnMetric{}, false
	}
	if v := proto.FieldText(cf, 21); v != "" {
		tm.Model = v
	} else if v := proto.FieldText(cf, 19); v != "" {
		tm.Model = v
	} else if v := extra["model_enum"]; v != "" {
		tm.Model = v
	} else if m, ok := proto.LastVarint(cf, 3); ok && m > 0 {
		tm.Model = modelEnumName(int(m))
	}

	if uRaw, ok := proto.LastBytes(cf, 4); ok {
		if uf, err := proto.ReadFields(uRaw); err == nil {
			if tm.Model == "" {
				if ms := proto.FieldText(uf, 1); ms != "" {
					tm.Model = ms
				} else if m, ok := proto.LastVarint(uf, 1); ok && m > 0 {
					tm.Model = modelEnumName(int(m))
				}
			}
			if v, ok := proto.LastVarint(uf, 2); ok {
				tm.InputTokens = int64(v)
			}
			if v, ok := proto.LastVarint(uf, 3); ok {
				tm.OutputTokens = int64(v)
			}
			if v, ok := proto.LastVarint(uf, 5); ok {
				tm.CacheReadTokens = int64(v)
			}
			if v, ok := proto.LastVarint(uf, 9); ok {
				tm.ThinkingTokens = int64(v)
			}
			if v, ok := proto.LastVarint(uf, 10); ok {
				tm.ResponseTokens = int64(v)
			}
		}
	}
	if csRaw, ok := proto.LastBytes(cf, 9); ok {
		if csf, err := proto.ReadFields(csRaw); err == nil {
			if cwRaw, ok := proto.LastBytes(csf, 10); ok {
				if cwf, err := proto.ReadFields(cwRaw); err == nil {
					if v, ok := proto.LastVarint(cwf, 1); ok {
						tm.ContextUsed = int64(v)
					}
					if v, ok := proto.LastVarint(cwf, 4); ok {
						tm.MaxContext = int(v)
					}
				}
			}
		}
	}
	if ttftRaw, ok := proto.LastBytes(cf, 11); ok {
		if sec, okD, _ := proto.DecodeDuration(ttftRaw); okD {
			tm.TTFTSeconds = sec
		}
	}
	if stRaw, ok := proto.LastBytes(cf, 12); ok {
		if sec, okD, _ := proto.DecodeDuration(stRaw); okD {
			tm.StreamSeconds = sec
		}
	}
	if tm.ContextUsed == 0 {
		tm.ContextUsed = tm.InputTokens + tm.CacheReadTokens
	}
	tm.Pool = classifyPool(tm.Model)
	if tm.OutputTokens > 0 && tm.StreamSeconds >= MinSpeedDurationSeconds {
		decodeSec := tm.StreamSeconds - tm.TTFTSeconds
		if decodeSec < MinDecodeDurationSeconds {
			decodeSec = tm.StreamSeconds
		}
		if decodeSec >= MinDecodeDurationSeconds {
			tps := float64(tm.OutputTokens) / decodeSec
			if tps <= MaxDecodeSpeedTPS {
				tm.DecodeTPS = tps
			}
		}
	}
	return tm, tm.Model != "" || tm.InputTokens > 0 || tm.OutputTokens > 0 || tm.ContextUsed > 0
}

func readTranscriptTurns(path, convID string) ([]TurnMetric, error) {
	info, err := proto.CheckNonSymlinkRegular(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if info.Size() > MaxTranscriptTailBytes {
		if _, err := f.Seek(info.Size()-MaxTranscriptTailBytes, io.SeekStart); err != nil {
			return nil, err
		}
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var turns []TurnMetric
	var prevTime time.Time
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var entry struct {
			Type            string `json:"type"`
			CreatedAt       string `json:"created_at"`
			Model           string `json:"model"`
			InputTokens     int64  `json:"input_tokens"`
			CacheReadTokens int64  `json:"cache_read_tokens"`
			OutputTokens    int64  `json:"output_tokens"`
		}
		if json.Unmarshal([]byte(line), &entry) != nil {
			continue
		}
		if entry.Type != "PLANNER_RESPONSE" || (entry.InputTokens == 0 && entry.OutputTokens == 0 && entry.CacheReadTokens == 0) {
			continue
		}
		ts, _ := parseFlexibleTime(entry.CreatedAt)
		tm := TurnMetric{
			When:            ts,
			SessionID:       convID,
			Model:           entry.Model,
			Pool:            classifyPool(entry.Model),
			InputTokens:     entry.InputTokens,
			CacheReadTokens: entry.CacheReadTokens,
			OutputTokens:    entry.OutputTokens,
			ContextUsed:     entry.InputTokens + entry.CacheReadTokens,
			Mode:            "effective",
		}
		if !ts.IsZero() && !prevTime.IsZero() && entry.OutputTokens > 0 {
			dt := ts.Sub(prevTime).Seconds()
			if dt >= 2.0 && dt <= 600.0 {
				tm.DecodeTPS = float64(entry.OutputTokens) / dt
			}
		}
		if !ts.IsZero() {
			prevTime = ts
		}
		turns = append(turns, tm)
	}
	return turns, nil
}

func aggregateSessionTurns(snap *Snapshot, turns []TurnMetric, stateDir string) {
	if len(turns) == 0 {
		if snap.ContextCap > 0 && snap.ContextUsed > 0 {
			snap.ContextAvail = maxInt64(0, int64(snap.ContextCap)-snap.ContextUsed)
			if snap.ContextPercent == 0 {
				snap.ContextPercent = float64(snap.ContextUsed) * 100.0 / float64(snap.ContextCap)
			}
		}
		return
	}
	last := turns[len(turns)-1]
	if snap.ActiveModel == "" {
		snap.ActiveModel = last.Model
	}
	if last.ContextUsed > 0 && snap.ContextUsed == 0 {
		snap.ContextUsed = last.ContextUsed
	}
	if last.MaxContext > 0 && snap.CeilingSource != "session" {
		snap.ContextCap = last.MaxContext
		snap.CeilingSource = "session"
	} else if snap.CeilingSource == "" {
		snap.CeilingSource = "configured"
		if snap.ContextCap == 0 {
			snap.ContextCap = configuredLimit(stateDir)
		}
		for _, tier := range LimitTiers {
			if int64(tier) >= snap.ContextUsed {
				snap.ContextCap = tier
				break
			}
			snap.ContextCap = LimitTiers[len(LimitTiers)-1]
		}
	}
	if snap.ContextCap > 0 {
		snap.ContextAvail = maxInt64(0, int64(snap.ContextCap)-snap.ContextUsed)
		if snap.ContextPercent == 0 {
			snap.ContextPercent = float64(snap.ContextUsed) * 100.0 / float64(snap.ContextCap)
		}
	}

	var tpsVals, ttftVals []float64
	var streamOut int64
	var streamDur float64
	modelAgg := map[string]*ModelSummary{}
	modelTPS := map[string][]float64{}

	start := len(turns) - SpeedSampleWindow
	if start < 0 {
		start = 0
	}
	snap.RecentTurns = turns[start:]

	for i, t := range turns {
		snap.TotalInput += t.InputTokens
		snap.TotalCached += t.CacheReadTokens
		snap.TotalOutput += t.OutputTokens
		snap.TotalThinking += t.ThinkingTokens
		if i >= start {
			if t.DecodeTPS > 0 {
				tpsVals = append(tpsVals, t.DecodeTPS)
				snap.LastTPS = t.DecodeTPS
				if t.Mode == "streaming" && t.StreamSeconds >= MinSpeedDurationSeconds {
					d := t.StreamSeconds - t.TTFTSeconds
					if d < MinDecodeDurationSeconds {
						d = t.StreamSeconds
					}
					streamOut += t.OutputTokens
					streamDur += d
					snap.SpeedMode = "streaming"
				}
			}
			if t.TTFTSeconds > 0 {
				ttftVals = append(ttftVals, t.TTFTSeconds)
				snap.TTFTSeconds = t.TTFTSeconds
			}
		}
		key := t.Model
		if key == "" {
			key = "unknown"
		}
		ms, ok := modelAgg[key]
		if !ok {
			ms = &ModelSummary{Model: key, Pool: t.Pool}
			modelAgg[key] = ms
		}
		ms.Calls++
		ms.InputTokens += t.InputTokens
		ms.CachedTokens += t.CacheReadTokens
		ms.OutputTokens += t.OutputTokens
		if t.DecodeTPS > 0 {
			modelTPS[key] = append(modelTPS[key], t.DecodeTPS)
		}
	}

	if snap.SpeedMode == "" {
		snap.SpeedMode = last.Mode
	}
	if streamDur > 0 && streamOut > 0 {
		snap.TPS = float64(streamOut) / streamDur
	} else if len(tpsVals) > 0 {
		snap.TPS = medianFloat(tpsVals)
	}
	if len(ttftVals) > 0 {
		snap.TTFTMedian = medianFloat(ttftVals)
	}
	if denom := snap.TotalInput + snap.TotalCached; denom > 0 {
		snap.CacheHitRate = float64(snap.TotalCached) / float64(denom)
	}
	for k, ms := range modelAgg {
		if denom := ms.InputTokens + ms.CachedTokens; denom > 0 {
			ms.CacheHitRate = float64(ms.CachedTokens) / float64(denom)
		}
		if vals := modelTPS[k]; len(vals) > 0 {
			ms.AvgTPS = medianFloat(vals)
		}
		snap.Models = append(snap.Models, *ms)
	}
	sort.Slice(snap.Models, func(i, j int) bool {
		return snap.Models[i].Calls > snap.Models[j].Calls
	})
}

func computeQuotaPools(turns []TurnMetric, now time.Time) []PoolQuota {
	pools := map[string]*PoolQuota{
		"gemini":     {Pool: "gemini"},
		"claude":     {Pool: "claude"},
		"thirdparty": {Pool: "thirdparty"},
	}
	cut5h := now.Add(-5 * time.Hour)
	cut7d := now.Add(-7 * 24 * time.Hour)
	for _, t := range turns {
		p := pools[t.Pool]
		if p == nil {
			continue
		}
		if t.When.IsZero() || !t.When.Before(cut7d) {
			p.Calls7d++
			p.Input7d += t.InputTokens
			p.Cached7d += t.CacheReadTokens
			p.Output7d += t.OutputTokens
		}
		if !t.When.IsZero() && !t.When.Before(cut5h) {
			p.Calls5h++
			p.Output5h += t.OutputTokens
			p.WindowActive = true
		}
	}
	return []PoolQuota{*pools["gemini"], *pools["claude"], *pools["thirdparty"]}
}

// FormatStatusLine renders a compact single-line capsule suitable for `agy` settings.json statusLine.
func FormatStatusLine(s *Snapshot, noColor bool, lang string) string {
	if s == nil {
		return ""
	}
	zh := lang == "zh"
	model := shortModelLabel(s.ActiveModel)
	if model == "" {
		model = "agy"
	}
	tpsStr := "--"
	if s.TPS > 0 {
		if s.TPS >= 100 {
			tpsStr = fmt.Sprintf("%.0f t/s", s.TPS)
		} else {
			tpsStr = fmt.Sprintf("%.1f t/s", s.TPS)
		}
	}
	ttftStr := "--"
	if s.TTFTSeconds > 0 {
		ttftStr = fmt.Sprintf("%.1fs", s.TTFTSeconds)
	}
	hitStr := fmt.Sprintf("%.0f%%", s.CacheHitRate*100)
	ctxStr := fmt.Sprintf("%s/%s (%.0f%%)", fmtTok(s.ContextUsed), fmtTok(int64(s.ContextCap)), s.ContextPercent)
	if zh {
		ctxLabel := "上下文"
		hitLabel := "缓存"
		line := fmt.Sprintf("[%s] %s | %s %s | TTFT %s | %s %s",
			model, tpsStr, ctxLabel, ctxStr, ttftStr, hitLabel, hitStr)
		if s.RunningSessions > 1 {
			line += fmt.Sprintf(" | 会话:%d", s.RunningSessions)
		}
		return colorizeStatusLine(line, s.ContextPercent, noColor)
	}
	line := fmt.Sprintf("[%s] %s | ctx %s | TTFT %s | hit %s",
		model, tpsStr, ctxStr, ttftStr, hitStr)
	if s.RunningSessions > 1 {
		line += fmt.Sprintf(" | active:%d", s.RunningSessions)
	}
	return colorizeStatusLine(line, s.ContextPercent, noColor)
}

func colorizeStatusLine(line string, pct float64, noColor bool) string {
	if noColor {
		return line
	}
	color := "\x1b[36m" // cyan
	if pct >= 85 {
		color = "\x1b[31m" // red
	} else if pct >= 65 {
		color = "\x1b[33m" // yellow
	}
	return color + line + "\x1b[0m"
}

// FormatMonitor renders a multi-line terminal dashboard mirroring agy-context-speed.
func FormatMonitor(s *Snapshot, lang string) string {
	if s == nil {
		return ""
	}
	var b strings.Builder
	zh := lang == "zh"
	if zh {
		fmt.Fprintf(&b, "=== AGY Lab 上下文与速度监控 (%s) ===\n", s.GeneratedAt.Format("15:04:05"))
		fmt.Fprintf(&b, "会话: %s  标题: %s\n", firstNonEmpty(s.ConversationID, "-"), firstNonEmpty(s.Title, "(无标题)"))
		fmt.Fprintf(&b, "模型: %s  状态: %s  运行中: %d\n", firstNonEmpty(s.ActiveModel, "-"), firstNonEmpty(s.Status, "-"), s.RunningSessions)
		fmt.Fprintf(&b, "速度: %.1f t/s (最近 %.1f t/s, %s)  TTFT: %.2fs (中位 %.2fs)\n",
			s.TPS, s.LastTPS, s.SpeedMode, s.TTFTSeconds, s.TTFTMedian)
		fmt.Fprintf(&b, "上下文: %s / %s (%.1f%%, 剩余 %s, 来源 %s)\n",
			fmtTok(s.ContextUsed), fmtTok(int64(s.ContextCap)), s.ContextPercent, fmtTok(s.ContextAvail), s.CeilingSource)
		fmt.Fprintf(&b, "累计: 输入 %s  缓读 %s  输出 %s (思考 %s)  缓存命中 %.1f%%\n",
			fmtTok(s.TotalInput), fmtTok(s.TotalCached), fmtTok(s.TotalOutput), fmtTok(s.TotalThinking), s.CacheHitRate*100)
	} else {
		fmt.Fprintf(&b, "=== AGY Lab Context & Speed Monitor (%s) ===\n", s.GeneratedAt.Format("15:04:05"))
		fmt.Fprintf(&b, "Session: %s  Title: %s\n", firstNonEmpty(s.ConversationID, "-"), firstNonEmpty(s.Title, "(untitled)"))
		fmt.Fprintf(&b, "Model:   %s  Status: %s  Active Sessions: %d\n", firstNonEmpty(s.ActiveModel, "-"), firstNonEmpty(s.Status, "-"), s.RunningSessions)
		fmt.Fprintf(&b, "Speed:   %.1f t/s (last %.1f t/s, %s)  TTFT: %.2fs (median %.2fs)\n",
			s.TPS, s.LastTPS, s.SpeedMode, s.TTFTSeconds, s.TTFTMedian)
		fmt.Fprintf(&b, "Context: %s / %s (%.1f%%, avail %s, %s)\n",
			fmtTok(s.ContextUsed), fmtTok(int64(s.ContextCap)), s.ContextPercent, fmtTok(s.ContextAvail), s.CeilingSource)
		fmt.Fprintf(&b, "Totals:  in=%s  cached=%s  out=%s (think=%s)  cacheHit=%.1f%%\n",
			fmtTok(s.TotalInput), fmtTok(s.TotalCached), fmtTok(s.TotalOutput), fmtTok(s.TotalThinking), s.CacheHitRate*100)
	}
	if len(s.Models) > 0 {
		b.WriteString("\nModels:\n")
		for _, m := range s.Models {
			fmt.Fprintf(&b, "  - %-28s calls=%-3d avgTPS=%-6.1f in=%-7s cached=%-7s out=%-7s hit=%.0f%%\n",
				shortModelLabel(m.Model), m.Calls, m.AvgTPS, fmtTok(m.InputTokens), fmtTok(m.CachedTokens), fmtTok(m.OutputTokens), m.CacheHitRate*100)
		}
	}
	if len(s.QuotaPools) > 0 {
		b.WriteString("\nQuota Pools (5h / 7d):\n")
		for _, p := range s.QuotaPools {
			fmt.Fprintf(&b, "  - %-10s 5h: %d calls (%s out) | 7d: %d calls (%s out)\n",
				p.Pool, p.Calls5h, fmtTok(p.Output5h), p.Calls7d, fmtTok(p.Output7d))
		}
	}
	return b.String()
}

// InstallStatusLine configures `statusLine` in <profileDir>/settings.json safely.
func InstallStatusLine(profileDir, command string) (string, error) {
	if profileDir == "" {
		profileDir = config.DefaultCLIGeminiRoot()
	}
	settingsPath := filepath.Join(profileDir, "settings.json")
	doc := map[string]any{}
	if raw, err := os.ReadFile(settingsPath); err == nil {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return "", fmt.Errorf("parse %s: %w", settingsPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	doc["statusLine"] = map[string]any{
		"type":               "command",
		"command":            command,
		"enabled":            true,
		"padding":            0,
		"stack_with_default": false,
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	if err := config.AtomicWriteFile(settingsPath, append(out, '\n'), 0o600); err != nil {
		return "", err
	}
	return settingsPath, nil
}

func extractStdinModel(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case map[string]any:
		for _, k := range []string{"display_name", "name", "id", "model"} {
			if s, ok := t[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func classifyPool(model string) string {
	m := strings.ToLower(model)
	switch {
	case strings.Contains(m, "claude"):
		return "claude"
	case strings.Contains(m, "gemini") || strings.Contains(m, "placeholder"):
		return "gemini"
	case strings.Contains(m, "agy-ext-") || strings.Contains(m, "gpt") || strings.Contains(m, "o1") || strings.Contains(m, "o3") || strings.Contains(m, "o4"):
		return "thirdparty"
	default:
		return "other"
	}
}

func modelEnumName(n int) string {
	if n >= 1000 && n < 100000 {
		return fmt.Sprintf("MODEL_PLACEHOLDER_M%d", n-1000)
	}
	return fmt.Sprintf("MODEL_%d", n)
}

func shortModelLabel(name string) string {
	s := strings.TrimSpace(name)
	for _, p := range []string{"MODEL_GOOGLE_", "MODEL_", "agy-ext-"} {
		s = strings.TrimPrefix(s, p)
	}
	return s
}

func fmtTok(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}

func medianFloat(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	m := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[m]
	}
	return (cp[m-1] + cp[m]) / 2
}

func parseFlexibleTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05-07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
