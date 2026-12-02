// SPDX-License-Identifier: MIT

// Package errors implements CLI conversation error collection, history persistence,
// redaction, grouping, terminal viewing, and 0600 text export.
package errors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mandiant/GoReSym/internal/agylab/config"
	"github.com/mandiant/GoReSym/internal/agylab/proto"
)

const (
	DefaultRetentionDays = 7
	DefaultMaxRecords    = 500
	HistoryFileName      = "model-errors.json"
)

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Record represents a redacted CLI conversation error step.
type Record struct {
	ConversationID       string    `json:"conversationId"`
	ParentConversationID string    `json:"parentConversationId,omitempty"`
	RootConversationID   string    `json:"rootConversationId,omitempty"`
	TrajectoryID         string    `json:"trajectoryId,omitempty"`
	StepIndex            int       `json:"stepIndex"`
	ErrorID              string    `json:"errorId,omitempty"`
	ErrorCode            string    `json:"errorCode,omitempty"`
	Model                string    `json:"model,omitempty"`
	OccurredAt           string    `json:"occurredAt,omitempty"`
	ObservedAt           string    `json:"observedAt,omitempty"`
	TimeSource           string    `json:"timeSource,omitempty"` // "step" or "summary"
	UserErrorMessage     string    `json:"userErrorMessage,omitempty"`
	ShortError           string    `json:"shortError,omitempty"`
	FullError            string    `json:"fullError,omitempty"`
	SortTime             time.Time `json:"-"`
}

// Group summarizes errors belonging to a root conversation.
type Group struct {
	ID     string   `json:"id"`
	Count  int      `json:"count"`
	Latest string   `json:"latest"`
	Items  []Record `json:"items"`
}

// QueryOptions controls error collection, filtering, and export.
type QueryOptions struct {
	ProfileDir     string
	StateDir       string
	ConversationID string
	All            bool
	Days           int
	MaxRecords     int
	FilterText     string
	FilterCode     string
	AppVersion     string
	NoCache        bool
}

// GroupID returns rootConversationId || parentConversationId || conversationId.
func (r Record) GroupID() string {
	if r.RootConversationID != "" {
		return r.RootConversationID
	}
	if r.ParentConversationID != "" {
		return r.ParentConversationID
	}
	return r.ConversationID
}

// Collect reads local CLI conversation DBs, merges with persisted history (0600), and returns filtered records.
func Collect(ctx context.Context, opts QueryOptions) ([]Record, []string, error) {
	if opts.ProfileDir == "" {
		opts.ProfileDir = config.DefaultCLIGeminiRoot()
	}
	if opts.Days <= 0 {
		opts.Days = DefaultRetentionDays
	}
	if opts.MaxRecords <= 0 {
		opts.MaxRecords = DefaultMaxRecords
	}
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(opts.Days) * 24 * time.Hour)

	var warnings []string
	var fresh []Record

	summaryMap := map[string]summaryMeta{}
	summariesDB := filepath.Join(opts.ProfileDir, "conversation_summaries.db")
	if _, err := proto.CheckNonSymlinkRegular(summariesDB); err == nil {
		rows, err := proto.QuerySQLiteJSON(ctx, summariesDB,
			`SELECT conversation_id, parent_conversation_id, last_modified_time FROM conversation_summaries;`)
		if err != nil {
			warnings = append(warnings, err.Error())
		} else {
			for _, r := range rows {
				cid := strings.ToLower(strings.TrimSpace(proto.StringVal(r, "conversation_id")))
				if cid != "" {
					summaryMap[cid] = summaryMeta{
						ParentID: strings.ToLower(strings.TrimSpace(proto.StringVal(r, "parent_conversation_id"))),
						Updated:  strings.TrimSpace(proto.StringVal(r, "last_modified_time")),
					}
				}
			}
		}
		if pRows, err := proto.QuerySQLiteJSON(ctx, summariesDB, `SELECT conversation_id, parent_id FROM conversation_parents;`); err == nil {
			for _, r := range pRows {
				cid := strings.ToLower(strings.TrimSpace(proto.StringVal(r, "conversation_id")))
				pid := strings.ToLower(strings.TrimSpace(proto.StringVal(r, "parent_id")))
				if cid != "" && pid != "" {
					sm := summaryMap[cid]
					if sm.ParentID == "" {
						sm.ParentID = pid
						summaryMap[cid] = sm
					}
				}
			}
		}
	}

	convDir := filepath.Join(opts.ProfileDir, "conversations")
	entries, err := os.ReadDir(convDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		warnings = append(warnings, err.Error())
	}
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".db") {
			continue
		}
		cid := strings.ToLower(strings.TrimSuffix(name, ".db"))
		if !uuidRe.MatchString(cid) {
			continue
		}
		dbPath := filepath.Join(convDir, name)
		recs, w := readConvErrors(ctx, dbPath, cid, summaryMap[cid], now)
		if w != "" {
			warnings = append(warnings, w)
		}
		fresh = append(fresh, recs...)
	}

	var combined []Record
	if !opts.NoCache && opts.StateDir != "" {
		cached, err := loadHistory(opts.StateDir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			warnings = append(warnings, fmt.Sprintf("history cache load: %v", err))
		}
		combined = mergeRecords(cached, fresh, cutoff, opts.MaxRecords)
		if err := saveHistory(opts.StateDir, combined); err != nil {
			warnings = append(warnings, fmt.Sprintf("history cache save: %v", err))
		}
	} else {
		combined = mergeRecords(nil, fresh, cutoff, opts.MaxRecords)
	}

	// Filter by cutoff, conversation/all, code, substring.
	var filtered []Record
	targetConv := strings.ToLower(strings.TrimSpace(opts.ConversationID))
	subFilter := strings.ToLower(strings.TrimSpace(opts.FilterText))
	codeFilter := strings.TrimSpace(opts.FilterCode)

	for _, r := range combined {
		st := sortTimestamp(r)
		if !st.IsZero() && st.Before(cutoff) {
			continue
		}
		r.SortTime = st
		if targetConv != "" && r.ConversationID != targetConv && r.ParentConversationID != targetConv && r.RootConversationID != targetConv && r.GroupID() != targetConv {
			continue
		}
		if codeFilter != "" && r.ErrorCode != codeFilter {
			continue
		}
		if subFilter != "" {
			blob := strings.ToLower(strings.Join([]string{r.UserErrorMessage, r.ShortError, r.FullError, r.Model, r.ConversationID}, "\n"))
			if !strings.Contains(blob, subFilter) {
				continue
			}
		}
		filtered = append(filtered, r)
	}

	sort.Slice(filtered, func(i, j int) bool {
		if !filtered[i].SortTime.Equal(filtered[j].SortTime) {
			return filtered[i].SortTime.After(filtered[j].SortTime)
		}
		if filtered[i].ConversationID != filtered[j].ConversationID {
			return filtered[i].ConversationID < filtered[j].ConversationID
		}
		return filtered[i].StepIndex > filtered[j].StepIndex
	})

	if targetConv == "" && !opts.All && len(filtered) > 0 {
		// Default to most recently errored conversation group (matching agy-lab `errors`).
		latestGroup := filtered[0].GroupID()
		var groupOnly []Record
		for _, r := range filtered {
			if r.GroupID() == latestGroup {
				groupOnly = append(groupOnly, r)
			}
		}
		filtered = groupOnly
	}
	if len(filtered) > opts.MaxRecords {
		filtered = filtered[:opts.MaxRecords]
	}
	return filtered, warnings, nil
}

type summaryMeta struct {
	ParentID string
	Updated  string
}

func readConvErrors(ctx context.Context, dbPath, cid string, sm summaryMeta, now time.Time) ([]Record, string) {
	rows, err := proto.QuerySQLiteJSON(ctx, dbPath,
		`SELECT idx, hex(metadata) AS meta_hex, hex(error_details) AS err_hex, hex(step_payload) AS payload_hex FROM steps WHERE step_type = 17 OR length(error_details) > 0 ORDER BY idx ASC;`)
	if err != nil {
		return nil, err.Error()
	}
	if len(rows) == 0 {
		return nil, ""
	}
	var parentID, rootID string
	if sm.ParentID != "" {
		parentID = sm.ParentID
	}
	if tRows, err := proto.QuerySQLiteJSON(ctx, dbPath,
		`SELECT hex(data) AS data_hex FROM trajectory_metadata_blob WHERE id = 'main' LIMIT 1;`); err == nil && len(tRows) > 0 {
		if b, err := proto.DecodeHexBlob(tRows[0]["data_hex"]); err == nil && len(b) > 0 {
			if tf, err := proto.ReadFields(b); err == nil {
				if p := strings.ToLower(strings.TrimSpace(proto.FieldText(tf, 5))); p != "" {
					parentID = p
				}
				if r := strings.ToLower(strings.TrimSpace(proto.FieldText(tf, 6))); r != "" {
					rootID = r
				}
			}
		}
	}

	var records []Record
	for _, r := range rows {
		idx64, _ := proto.Int64Val(r, "idx")
		errBlob, _ := proto.DecodeHexBlob(r["err_hex"])
		payBlob, _ := proto.DecodeHexBlob(r["payload_hex"])
		metaBlob, _ := proto.DecodeHexBlob(r["meta_hex"])

		det, ok := decodeErrorDetails(errBlob, payBlob)
		if !ok {
			continue
		}
		smMeta := decodeStepMeta(metaBlob)
		occurred := ""
		timeSource := "step"
		if !smMeta.When.IsZero() {
			occurred = smMeta.When.UTC().Format(time.RFC3339Nano)
		} else if sm.Updated != "" {
			occurred = sm.Updated
			timeSource = "summary"
		}
		rec := Record{
			ConversationID:       cid,
			ParentConversationID: parentID,
			RootConversationID:   rootID,
			TrajectoryID:         smMeta.TrajectoryID,
			StepIndex:            int(idx64),
			ErrorID:              det.ErrorID,
			ErrorCode:            det.ErrorCode,
			Model:                RedactErrorText(smMeta.Model),
			OccurredAt:           occurred,
			ObservedAt:           now.UTC().Format(time.RFC3339Nano),
			TimeSource:           timeSource,
			UserErrorMessage:     RedactErrorText(det.UserErrorMessage),
			ShortError:           RedactErrorText(det.ShortError),
			FullError:            RedactErrorText(det.FullError),
		}
		if rec.ErrorCode == "" && rec.UserErrorMessage == "" && rec.ShortError == "" && rec.FullError == "" {
			continue
		}
		records = append(records, rec)
	}
	return records, ""
}

type stepMeta struct {
	When         time.Time
	Model        string
	TrajectoryID string
}

func decodeStepMeta(blob []byte) stepMeta {
	var out stepMeta
	fields, err := proto.ReadFields(blob)
	if err != nil {
		return out
	}
	for _, fn := range []int{8, 7, 1} {
		if raw, ok := proto.LastBytes(fields, fn); ok {
			if ts, okTS, _ := proto.DecodeTimestamp(raw); okTS {
				out.When = ts
				break
			}
		}
	}
	if mRaw, ok := proto.LastBytes(fields, 24); ok {
		if mf, err := proto.ReadFields(mRaw); err == nil {
			out.Model = proto.FieldText(mf, 8)
			if out.Model == "" {
				out.Model = proto.FieldText(mf, 20)
			}
		}
	}
	if rRaw, ok := proto.LastBytes(fields, 20); ok {
		if rf, err := proto.ReadFields(rRaw); err == nil {
			out.TrajectoryID = proto.FieldText(rf, 1)
		}
	}
	return out
}

type decodedError struct {
	ErrorID          string
	ErrorCode        string
	UserErrorMessage string
	ShortError       string
	FullError        string
}

func decodeErrorDetails(errBlob, payBlob []byte) (decodedError, bool) {
	blob := errBlob
	if len(blob) == 0 && len(payBlob) > 0 {
		if pf, err := proto.ReadFields(payBlob); err == nil {
			if em, ok := proto.LastBytes(pf, 24); ok {
				if emf, err := proto.ReadFields(em); err == nil {
					if inner, ok := proto.LastBytes(emf, 3); ok {
						blob = inner
					}
				}
			}
		}
	}
	if len(blob) == 0 {
		return decodedError{}, false
	}
	fields, err := proto.ReadFields(blob)
	if err != nil {
		return decodedError{}, false
	}
	if v, ok := proto.LastVarint(fields, 4); ok && v == 1 {
		return decodedError{}, false // is_benign
	}
	out := decodedError{
		ErrorID:          proto.FieldText(fields, 6),
		UserErrorMessage: proto.FieldText(fields, 1),
		ShortError:       proto.FieldText(fields, 2),
		FullError:        proto.FieldText(fields, 3),
	}
	if out.ShortError == "" {
		out.ShortError = proto.FieldText(fields, 9)
	}
	if c, ok := proto.LastVarint(fields, 7); ok {
		out.ErrorCode = strconv.FormatInt(int64(c), 10)
	}
	return out, true
}

func dedupKey(r Record) string {
	if r.ErrorID != "" {
		return r.ConversationID + "|id:" + r.ErrorID
	}
	return fmt.Sprintf("%s|traj:%s|step:%d", r.ConversationID, r.TrajectoryID, r.StepIndex)
}

func mergeRecords(existing, fresh []Record, cutoff time.Time, maxRecords int) []Record {
	byKey := map[string]Record{}
	for _, r := range existing {
		if st := sortTimestamp(r); !st.IsZero() && st.Before(cutoff) {
			continue
		}
		byKey[dedupKey(r)] = r
	}
	for _, r := range fresh {
		k := dedupKey(r)
		if prev, ok := byKey[k]; ok {
			byKey[k] = mergeTwo(prev, r)
		} else {
			byKey[k] = r
		}
	}
	out := make([]Record, 0, len(byKey))
	for _, r := range byKey {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return sortTimestamp(out[i]).After(sortTimestamp(out[j]))
	})
	if len(out) > maxRecords {
		out = out[:maxRecords]
	}
	return out
}

func mergeTwo(a, b Record) Record {
	out := a
	if len(b.UserErrorMessage) > len(out.UserErrorMessage) {
		out.UserErrorMessage = b.UserErrorMessage
	}
	if len(b.ShortError) > len(out.ShortError) {
		out.ShortError = b.ShortError
	}
	if len(b.FullError) > len(out.FullError) {
		out.FullError = b.FullError
	}
	if out.ErrorCode == "" {
		out.ErrorCode = b.ErrorCode
	}
	if out.Model == "" {
		out.Model = b.Model
	}
	if b.OccurredAt != "" && (out.OccurredAt == "" || out.TimeSource == "summary") {
		out.OccurredAt = b.OccurredAt
		out.TimeSource = b.TimeSource
	}
	return out
}

func loadHistory(stateDir string) ([]Record, error) {
	path := filepath.Join(stateDir, HistoryFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Version int      `json:"version"`
		Records []Record `json:"records"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc.Records, nil
}

func saveHistory(stateDir string, records []Record) error {
	doc := struct {
		Version int      `json:"version"`
		Records []Record `json:"records"`
	}{Version: 1, Records: records}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(filepath.Join(stateDir, HistoryFileName), append(b, '\n'), 0o600)
}

func sortTimestamp(r Record) time.Time {
	for _, s := range []string{r.OccurredAt, r.ObservedAt} {
		if t, ok := parseTime(s); ok {
			return t
		}
	}
	return time.Time{}
}

func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// GroupRecords groups error records by root/parent conversation ID.
func GroupRecords(records []Record) []Group {
	byID := map[string]*Group{}
	var order []string
	for _, r := range records {
		gid := r.GroupID()
		if gid == "" {
			continue
		}
		g, ok := byID[gid]
		if !ok {
			ts := r.OccurredAt
			if ts == "" {
				ts = r.ObservedAt
			}
			g = &Group{ID: gid, Latest: ts}
			byID[gid] = g
			order = append(order, gid)
		}
		g.Count++
		g.Items = append(g.Items, r)
	}
	out := make([]Group, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out
}

// FormatListTSV renders compact TSV lines matching `agy-lab errors --list`.
func FormatListTSV(records []Record) string {
	groups := GroupRecords(records)
	var b strings.Builder
	for _, g := range groups {
		model := ""
		code := ""
		summary := ""
		if len(g.Items) > 0 {
			model = g.Items[0].Model
			code = g.Items[0].ErrorCode
			summary = firstLine(g.Items[0].ShortError, g.Items[0].UserErrorMessage, g.Items[0].FullError)
		}
		fmt.Fprintf(&b, "%s\t%d\t%s\t%s\t%s\t%s\n", g.ID, g.Count, g.Latest, model, code, summary)
	}
	return b.String()
}

// FormatReport renders a human-readable redacted text report.
func FormatReport(records []Record, appVersion string) string {
	groups := GroupRecords(records)
	if len(groups) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Antigravity Lab CLI Error Report\n")
	fmt.Fprintf(&b, "Exported At: %s\n", time.Now().UTC().Format(time.RFC3339))
	if appVersion != "" {
		fmt.Fprintf(&b, "App Version: %s\n", RedactErrorText(appVersion))
	}
	fmt.Fprintf(&b, "Platform: %s/%s\n", runtime.GOOS, runtime.GOARCH)

	for _, g := range groups {
		fmt.Fprintf(&b, "\nConversation ID: %s\n", g.ID)
		for _, r := range g.Items {
			b.WriteString("\n")
			if r.OccurredAt != "" {
				lbl := "Occurred At"
				if r.TimeSource == "summary" {
					lbl = "Conversation Updated At"
				}
				fmt.Fprintf(&b, "%s: %s\n", lbl, r.OccurredAt)
			} else if r.ObservedAt != "" {
				fmt.Fprintf(&b, "First Observed At: %s\n", r.ObservedAt)
			}
			if r.Model != "" {
				fmt.Fprintf(&b, "Model: %s\n", r.Model)
			}
			if r.ConversationID != "" && r.ConversationID != g.ID {
				fmt.Fprintf(&b, "Child Conversation ID: %s\n", r.ConversationID)
			}
			if r.TrajectoryID != "" && r.TrajectoryID != r.ConversationID {
				fmt.Fprintf(&b, "Trajectory ID: %s\n", r.TrajectoryID)
			}
			if r.StepIndex >= 0 {
				fmt.Fprintf(&b, "Step Index: %d\n", r.StepIndex)
			}
			if r.ErrorCode != "" {
				fmt.Fprintf(&b, "Error Code: %s\n", r.ErrorCode)
			}
			var msgs []string
			seen := map[string]bool{}
			for _, m := range []string{r.UserErrorMessage, r.ShortError, r.FullError} {
				if m != "" && m != Redacted && m != RedactedRaw && !seen[m] {
					seen[m] = true
					msgs = append(msgs, m)
				}
			}
			if len(msgs) > 0 {
				b.WriteString("\nError Details:\n")
				b.WriteString(strings.Join(msgs, "\n\n"))
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}

// WriteExclusiveReport writes report text to path refusing to overwrite existing files (0600).
func WriteExclusiveReport(path, content string) error {
	if err := config.EnsureDir(filepath.Dir(path)); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(content)
	return err
}

func firstLine(vals ...string) string {
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v != "" {
			if idx := strings.IndexByte(v, '\n'); idx >= 0 {
				v = v[:idx]
			}
			if len(v) > 120 {
				return v[:120] + "..."
			}
			return v
		}
	}
	return ""
}
