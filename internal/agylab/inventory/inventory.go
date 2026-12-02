// SPDX-License-Identifier: MIT

// Package inventory implements zero-header structural recording of Cloud Code and external model calls.
package inventory

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mandiant/GoReSym/internal/agylab/config"
	"github.com/mandiant/GoReSym/internal/agylab/stability"
)

const (
	InventoryFileName     = "cloud-request-inventory.json"
	ExternalCallsFileName = "external-calls.jsonl"
	CompletedMarkerName   = ".completed"
	RetainedRuns          = 10
	MaxRecentOutlines     = 3
	MaxVariants           = 10
	MaxRecentCalls        = 200
)

var sampledPaths = map[string]bool{
	"/v1internal:streamGenerateContent":  true,
	"/v1internal:fetchAvailableModels":   true,
	"/v1internal:writeTrajectoryAcls":    true,
	"/v1internal:listExperiments":        true,
}

// CallDetail captures non-sensitive telemetry of one external model call.
type CallDetail struct {
	Session              string `json:"session,omitempty"`
	RequestType          string `json:"requestType,omitempty"`
	UserTurns            int    `json:"userTurns"`
	System               string `json:"system,omitempty"`
	Tools                string `json:"tools,omitempty"`
	SystemUpdate         bool   `json:"systemUpdate"`
	PromptTokens         int64  `json:"promptTokens"`
	CachedTokens         int64  `json:"cachedTokens"`
	CacheWriteTokens     int64  `json:"cacheWriteTokens,omitempty"`
	RequestedServiceTier string `json:"requestedServiceTier,omitempty"`
	ServiceTier          string `json:"serviceTier,omitempty"`
	Failed               bool   `json:"failed,omitempty"`
	UnofferedCalls       int    `json:"unofferedCalls,omitempty"`
}

// RequestBucket aggregates metrics for one (method, path) endpoint.
type RequestBucket struct {
	Method            string                    `json:"method"`
	Path              string                    `json:"path"`
	Count             int                       `json:"count"`
	QueryKeys         []string                  `json:"queryKeys,omitempty"`
	Models            map[string]int            `json:"models,omitempty"`
	Statuses          map[string]int            `json:"statuses,omitempty"`
	RequestShape      map[string]any            `json:"requestShape,omitempty"`
	ResponseShape     map[string]any            `json:"responseShape,omitempty"`
	OrchestratorFlags []string                  `json:"orchestratorFlags,omitempty"`
	RecentOutlines    [][]string                `json:"recentOutlines,omitempty"`
	Cache             *CacheStats               `json:"cache,omitempty"`
	SystemVariants    map[string]any            `json:"systemVariants,omitempty"`
	ToolVariants      map[string]any            `json:"toolVariants,omitempty"`
	RecentCalls       []CallDetail              `json:"recentCalls,omitempty"`
	variantOrderSys   []string
	variantOrderTool  []string
}

// CacheStats tracks cumulative prompt and cached tokens for an endpoint.
type CacheStats struct {
	PromptTokens int64   `json:"promptTokens"`
	CachedTokens int64   `json:"cachedTokens"`
	HitRate      float64 `json:"hitRate"`
}

// Document is the persisted cloud-request-inventory.json schema.
type Document struct {
	UpdatedAt               string           `json:"updatedAt"`
	ExternalCallsBytes      int64            `json:"externalCallsBytes"`
	ExternalCallsIncomplete bool             `json:"externalCallsIncomplete,omitempty"`
	Requests                []*RequestBucket `json:"requests"`
}

// RunMeta describes one run folder under request-inventories/.
type RunMeta struct {
	ID        string `json:"id"`
	Dir       string `json:"-"`
	Mode      string `json:"mode"`
	UpdatedAt string `json:"updatedAt"`
	Completed bool   `json:"completed"`
}

// Recorder records per-run HTTP endpoint metadata without ever storing HTTP headers or prompt text.
type Recorder struct {
	mu           sync.Mutex
	baseStateDir string
	mode         string
	runDir       string
	invPath      string
	callsPath    string
	doc          Document
	buckets      map[string]*RequestBucket
	seenSys      map[string]bool
	seenTools    map[string]bool
	flushedOnce  bool
	closed       bool
	timer        *time.Timer
}

// NewRecorder initializes a lazy per-run inventory recorder under <stateDir>/request-inventories/.
func NewRecorder(stateDir, mode string) *Recorder {
	if mode == "" {
		mode = "local"
	}
	return &Recorder{
		baseStateDir: stateDir,
		mode:         mode,
		buckets:      make(map[string]*RequestBucket),
		seenSys:      make(map[string]bool),
		seenTools:    make(map[string]bool),
	}
}

func (r *Recorder) ensureInitializedLocked() error {
	if r.runDir != "" {
		return nil
	}
	var rnd [3]byte
	_, _ = rand.Read(rnd[:])
	ts := strings.NewReplacer(":", "-", ".", "-").Replace(time.Now().UTC().Format("2006-01-02T15-04-05.000Z"))
	runName := fmt.Sprintf("%s-%d-%s-%s", ts, os.Getpid(), r.mode, hex.EncodeToString(rnd[:]))
	r.runDir = filepath.Join(r.baseStateDir, "request-inventories", runName)
	if err := config.EnsureDir(r.runDir); err != nil {
		return err
	}
	r.invPath = filepath.Join(r.runDir, InventoryFileName)
	r.callsPath = filepath.Join(r.runDir, ExternalCallsFileName)
	return nil
}

// Record increments count, query keys, model, and status for (method, rawURL).
func (r *Recorder) Record(method, rawURL, model, status string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	b := r.bucketLocked(method, rawURL)
	b.Count++
	if model != "" {
		if b.Models == nil {
			b.Models = map[string]int{}
		}
		b.Models[model]++
	}
	if status != "" {
		if b.Statuses == nil {
			b.Statuses = map[string]int{}
		}
		b.Statuses[status]++
	}
	r.scheduleFlushLocked()
}

// RecordOutline appends a structural conversation outline (max 3 recent).
func (r *Recorder) RecordOutline(rawURL string, contents any) {
	outline := OutlineContents(contents)
	if len(outline) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	b := r.bucketLocked("POST", rawURL)
	b.RecentOutlines = append(b.RecentOutlines, outline)
	if len(b.RecentOutlines) > MaxRecentOutlines {
		b.RecentOutlines = b.RecentOutlines[len(b.RecentOutlines)-MaxRecentOutlines:]
	}
	r.scheduleFlushLocked()
}

// SampleRequest records sanitized JSON structure for sampled Cloud Code paths.
func (r *Recorder) SampleRequest(method, rawURL string, body any) {
	p := pathOnly(rawURL)
	if !sampledPaths[p] || body == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	b := r.bucketLocked(method, rawURL)
	if b.RequestShape == nil {
		b.RequestShape = map[string]any{}
	}
	AddShape(b.RequestShape, body, "", 0, false)
	r.scheduleFlushLocked()
}

// SampleResponse records sanitized JSON structure and orchestrator flags for sampled paths.
func (r *Recorder) SampleResponse(method, rawURL string, rawBody []byte, contentEncoding string) {
	p := pathOnly(rawURL)
	if !sampledPaths[p] || len(rawBody) == 0 || len(rawBody) > MaxSample {
		return
	}
	decoded := decodeCompressed(rawBody, contentEncoding)
	var doc any
	if json.Unmarshal(decoded, &doc) != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	b := r.bucketLocked(method, rawURL)
	if b.ResponseShape == nil {
		b.ResponseShape = map[string]any{}
	}
	AddShape(b.ResponseShape, doc, "", 0, false)
	if p == "/v1internal:listExperiments" {
		if m, ok := doc.(map[string]any); ok {
			b.OrchestratorFlags = ExtractOrchestratorFlags(m)
		}
	}
	r.scheduleFlushLocked()
}

// RecordExternalCall appends external call stats, prefix shapes, and writes external-calls.jsonl.
func (r *Recorder) RecordExternalCall(rawURL, model string, detail CallDetail, shape stability.PrefixShape) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	_ = r.ensureInitializedLocked()
	b := r.bucketLocked("POST", rawURL)
	detail.System = shape.System
	detail.Tools = shape.Tools

	if detail.PromptTokens > 0 || detail.CachedTokens > 0 {
		if b.Cache == nil {
			b.Cache = &CacheStats{}
		}
		b.Cache.PromptTokens += detail.PromptTokens
		b.Cache.CachedTokens += detail.CachedTokens
		if denom := b.Cache.PromptTokens + b.Cache.CachedTokens; denom > 0 {
			b.Cache.HitRate = float64(b.Cache.CachedTokens) / float64(denom)
		}
	}
	if shape.System != "" && len(shape.SystemSections) > 0 {
		if b.SystemVariants == nil {
			b.SystemVariants = map[string]any{}
		}
		if _, exists := b.SystemVariants[shape.System]; !exists {
			b.SystemVariants[shape.System] = shape.SystemSections
			b.variantOrderSys = append(b.variantOrderSys, shape.System)
			if len(b.variantOrderSys) > MaxVariants {
				drop := b.variantOrderSys[0]
				b.variantOrderSys = b.variantOrderSys[1:]
				delete(b.SystemVariants, drop)
			}
		}
		if !r.seenSys[shape.System] {
			r.seenSys[shape.System] = true
			r.appendJSONLLocked(map[string]any{
				"variant":     "system",
				"hash":        shape.System,
				"description": shape.SystemSections,
			})
		}
	}
	if shape.Tools != "" && len(shape.ToolList) > 0 {
		if b.ToolVariants == nil {
			b.ToolVariants = map[string]any{}
		}
		if _, exists := b.ToolVariants[shape.Tools]; !exists {
			b.ToolVariants[shape.Tools] = shape.ToolList
			b.variantOrderTool = append(b.variantOrderTool, shape.Tools)
			if len(b.variantOrderTool) > MaxVariants {
				drop := b.variantOrderTool[0]
				b.variantOrderTool = b.variantOrderTool[1:]
				delete(b.ToolVariants, drop)
			}
		}
		if !r.seenTools[shape.Tools] {
			r.seenTools[shape.Tools] = true
			r.appendJSONLLocked(map[string]any{
				"variant":     "tools",
				"hash":        shape.Tools,
				"description": shape.ToolList,
			})
		}
	}
	b.RecentCalls = append(b.RecentCalls, detail)
	if len(b.RecentCalls) > MaxRecentCalls {
		b.RecentCalls = b.RecentCalls[len(b.RecentCalls)-MaxRecentCalls:]
	}
	r.appendJSONLLocked(map[string]any{
		"at":                   time.Now().UTC().Format(time.RFC3339Nano),
		"path":                 pathOnly(rawURL),
		"model":                model,
		"session":              detail.Session,
		"requestType":          detail.RequestType,
		"userTurns":            detail.UserTurns,
		"system":               detail.System,
		"tools":                detail.Tools,
		"systemUpdate":         detail.SystemUpdate,
		"promptTokens":         detail.PromptTokens,
		"cachedTokens":         detail.CachedTokens,
		"cacheWriteTokens":     detail.CacheWriteTokens,
		"requestedServiceTier": detail.RequestedServiceTier,
		"serviceTier":          detail.ServiceTier,
		"failed":               detail.Failed,
		"unofferedCalls":       detail.UnofferedCalls,
	})
	r.scheduleFlushLocked()
}

// WantsResponse reports whether rawURL is sampled for response shape capture.
func WantsResponse(rawURL string) bool {
	return sampledPaths[pathOnly(rawURL)]
}

// RunDir returns the directory created for this recorder run (empty if no requests recorded yet).
func (r *Recorder) RunDir() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.runDir
}

// Close flushes pending inventory JSON, writes `.completed`, and prunes old finished runs (> 10).
func (r *Recorder) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	var err error
	if r.runDir != "" {
		err = r.flushLocked()
		_ = config.AtomicWriteFile(filepath.Join(r.runDir, CompletedMarkerName), []byte("completed\n"), 0o600)
	}
	base := r.baseStateDir
	r.mu.Unlock()
	if base != "" {
		pruneFinishedRuns(base, RetainedRuns)
	}
	return err
}

func (r *Recorder) bucketLocked(method, rawURL string) *RequestBucket {
	u, err := url.Parse(rawURL)
	p := rawURL
	var qkeys []string
	if err == nil {
		p = u.Path
		for k := range u.Query() {
			qkeys = append(qkeys, k)
		}
		sort.Strings(qkeys)
	}
	key := strings.ToUpper(method) + " " + p
	b, ok := r.buckets[key]
	if !ok {
		b = &RequestBucket{
			Method: strings.ToUpper(method),
			Path:   p,
		}
		r.buckets[key] = b
		r.doc.Requests = append(r.doc.Requests, b)
	}
	for _, k := range qkeys {
		if !containsStr(b.QueryKeys, k) {
			b.QueryKeys = append(b.QueryKeys, k)
		}
	}
	sort.Strings(b.QueryKeys)
	return b
}

func (r *Recorder) appendJSONLLocked(obj any) {
	if r.callsPath == "" {
		return
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return
	}
	f, err := os.OpenFile(r.callsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		r.doc.ExternalCallsIncomplete = true
		return
	}
	_, wErr := f.Write(append(b, '\n'))
	_ = f.Close()
	if wErr != nil {
		r.doc.ExternalCallsIncomplete = true
		return
	}
	if info, err := os.Stat(r.callsPath); err == nil {
		r.doc.ExternalCallsBytes = info.Size()
	}
}

func (r *Recorder) scheduleFlushLocked() {
	if !r.flushedOnce {
		r.flushedOnce = true
		_ = r.flushLocked()
		return
	}
	if r.timer != nil {
		return
	}
	r.timer = time.AfterFunc(500*time.Millisecond, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.timer = nil
		if !r.closed && r.runDir != "" {
			_ = r.flushLocked()
		}
	})
}

func (r *Recorder) flushLocked() error {
	if err := r.ensureInitializedLocked(); err != nil {
		return err
	}
	r.doc.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	b, err := json.MarshalIndent(r.doc, "", "  ")
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(r.invPath, append(b, '\n'), 0o600)
}

// ListRuns lists recorded inventory runs sorted newest-first.
func ListRuns(stateDir string) ([]RunMeta, error) {
	root := filepath.Join(stateDir, "request-inventories")
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var runs []RunMeta
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		dir := filepath.Join(root, ent.Name())
		invFile := filepath.Join(dir, InventoryFileName)
		raw, err := os.ReadFile(invFile)
		if err != nil {
			continue
		}
		var doc Document
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		mode := "local"
		if strings.Contains(ent.Name(), "-google-") {
			mode = "google"
		}
		_, compErr := os.Stat(filepath.Join(dir, CompletedMarkerName))
		runs = append(runs, RunMeta{
			ID:        ent.Name(),
			Dir:       dir,
			Mode:      mode,
			UpdatedAt: doc.UpdatedAt,
			Completed: compErr == nil,
		})
	}
	sort.Slice(runs, func(i, j int) bool {
		return runs[i].UpdatedAt > runs[j].UpdatedAt
	})
	return runs, nil
}

// ExportRuns exports one run, all runs, or the latest run as a JSON snapshot.
func ExportRuns(stateDir, runID string, all bool) ([]byte, error) {
	runs, err := ListRuns(stateDir)
	if err != nil {
		return nil, err
	}
	if len(runs) == 0 {
		return nil, errors.New("no request inventory runs found")
	}
	var selected []RunMeta
	if all {
		selected = runs
	} else if runID != "" {
		for _, r := range runs {
			if r.ID == runID {
				selected = append(selected, r)
				break
			}
		}
		if len(selected) == 0 {
			return nil, fmt.Errorf("run %q not found", runID)
		}
	} else {
		selected = runs[:1]
	}

	type exportedRun struct {
		ID                      string           `json:"id"`
		Mode                    string           `json:"mode"`
		UpdatedAt               string           `json:"updatedAt"`
		Requests                []*RequestBucket `json:"requests"`
		ExternalCallsIncomplete bool             `json:"externalCallsIncomplete,omitempty"`
		ExternalCalls           []json.RawMessage `json:"externalCalls,omitempty"`
	}
	payload := struct {
		ExportedAt string        `json:"exportedAt"`
		Runs       []exportedRun `json:"runs"`
	}{
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
	}

	for _, r := range selected {
		raw, err := os.ReadFile(filepath.Join(r.Dir, InventoryFileName))
		if err != nil {
			continue
		}
		var doc Document
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		er := exportedRun{
			ID:                      r.ID,
			Mode:                    r.Mode,
			UpdatedAt:               doc.UpdatedAt,
			Requests:                doc.Requests,
			ExternalCallsIncomplete: doc.ExternalCallsIncomplete,
		}
		if doc.ExternalCallsBytes > 0 {
			if f, err := os.Open(filepath.Join(r.Dir, ExternalCallsFileName)); err == nil {
				limited := io.LimitReader(f, doc.ExternalCallsBytes)
				sc := bufio.NewScanner(limited)
				sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
				for sc.Scan() {
					line := bytes.TrimSpace(sc.Bytes())
					if len(line) > 0 && json.Valid(line) {
						cp := make([]byte, len(line))
						copy(cp, line)
						er.ExternalCalls = append(er.ExternalCalls, json.RawMessage(cp))
					}
				}
				_ = f.Close()
			}
		}
		payload.Runs = append(payload.Runs, er)
	}
	return json.MarshalIndent(payload, "", "  ")
}

func pruneFinishedRuns(stateDir string, keep int) {
	runs, err := ListRuns(stateDir)
	if err != nil || len(runs) <= keep {
		return
	}
	var finished []RunMeta
	for _, r := range runs {
		if r.Completed || !runProcessAlive(r.ID) {
			finished = append(finished, r)
		}
	}
	if len(finished) <= keep {
		return
	}
	for _, r := range finished[keep:] {
		_ = os.RemoveAll(r.Dir)
	}
}

func runProcessAlive(runID string) bool {
	// runID format: <YYYY>-<MM>-<DD>T<HH>-<MM>-<SS>-<MS>Z-<pid>-<mode>-<rand>
	parts := strings.Split(runID, "-")
	if len(parts) < 4 {
		return false
	}
	pid, err := strconv.Atoi(parts[len(parts)-3])
	if err != nil || pid <= 1 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

func decodeCompressed(raw []byte, enc string) []byte {
	if !strings.Contains(strings.ToLower(enc), "gzip") {
		return raw
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return raw
	}
	defer gr.Close()
	out, err := io.ReadAll(io.LimitReader(gr, MaxSample+1))
	if err != nil || len(out) > MaxSample {
		return raw
	}
	return out
}

func pathOnly(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
		return u.Path
	}
	return rawURL
}

func containsStr(arr []string, target string) bool {
	for _, s := range arr {
		if s == target {
			return true
		}
	}
	return false
}
