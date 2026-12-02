// SPDX-License-Identifier: MIT

package sync

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMergeBidirectionalDryRunAndConflictBackup(t *testing.T) {
	root := t.TempDir()
	dirA := filepath.Join(root, "lab", "agy-lab-cli")
	dirB := filepath.Join(root, "official", "antigravity-cli")
	bakDir := filepath.Join(root, "backup")

	// File only in A
	if err := os.MkdirAll(filepath.Join(dirA, "conversations"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "conversations", "c1.pb"), []byte("conv-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	// File only in B
	if err := os.MkdirAll(filepath.Join(dirB, "brain"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "brain", "note.md"), []byte("brain-b"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Conflicting file in both (A newer)
	pA := filepath.Join(dirA, "conversations", "shared.pb")
	pB := filepath.Join(dirB, "conversations", "shared.pb")
	_ = os.MkdirAll(filepath.Dir(pB), 0o700)
	_ = os.WriteFile(pB, []byte("older-b"), 0o600)
	_ = os.WriteFile(pA, []byte("newer-a"), 0o600)
	oldTime := time.Now().Add(-2 * time.Hour)
	newTime := time.Now()
	_ = os.Chtimes(pB, oldTime, oldTime)
	_ = os.Chtimes(pA, newTime, newTime)

	// Project name collision test
	projA := filepath.Join(root, "lab", "config", "projects")
	projB := filepath.Join(root, "official", "config", "projects")
	_ = os.MkdirAll(projA, 0o700)
	_ = os.MkdirAll(projB, 0o700)
	_ = os.WriteFile(filepath.Join(projA, "p1.json"), []byte(`{"id":"p1","name":"MyApp"}`), 0o600)
	_ = os.WriteFile(filepath.Join(projB, "p2.json"), []byte(`{"id":"p2","name":"myapp"}`), 0o600)

	// Dry-run must not mutate B
	dry, err := MergeBidirectional(dirA, dirB, bakDir, true)
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if len(dry.Copied) != 3 {
		t.Fatalf("dry-run copied = %v, want 3 entries", dry.Copied)
	}
	if _, err := os.Stat(filepath.Join(dirB, "conversations", "c1.pb")); !os.IsNotExist(err) {
		t.Fatalf("dry-run unexpectedly modified dirB")
	}

	// Real merge
	realRep, err := MergeBidirectional(dirA, dirB, bakDir, false)
	if err != nil {
		t.Fatalf("MergeBidirectional: %v", err)
	}
	if len(realRep.MergedProj) != 2 {
		t.Fatalf("MergedProj = %v, want 2", realRep.MergedProj)
	}
	gotB, _ := os.ReadFile(pB)
	if string(gotB) != "newer-a" {
		t.Fatalf("conflict resolution = %q, want newer-a", gotB)
	}
	bakRaw, err := os.ReadFile(filepath.Join(bakDir, "B", "conversations", "shared.pb"))
	if err != nil || string(bakRaw) != "older-b" {
		t.Fatalf("backup missing older-b: %q, err=%v", bakRaw, err)
	}
	mergedP1, _ := os.ReadFile(filepath.Join(projB, "p1.json"))
	var doc map[string]any
	_ = json.Unmarshal(mergedP1, &doc)
	if doc["name"] != "MyApp 2" {
		t.Fatalf("collision project rename = %v, want MyApp 2", doc["name"])
	}
}

func TestSharedAndSeparateHistoryLinks(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	labApp := filepath.Join(root, "lab", "agy-lab-cli")
	offApp := filepath.Join(root, "official", "antigravity-cli")
	_ = os.MkdirAll(filepath.Join(labApp, "conversations"), 0o700)
	_ = os.WriteFile(filepath.Join(labApp, "conversations", "local.pb"), []byte("1"), 0o600)

	rep, err := SetHistoryLinkMode(stateDir, labApp, offApp, ModeShared, false)
	if err != nil {
		t.Fatalf("SetHistoryLinkMode shared: %v", err)
	}
	if len(rep.Linked) == 0 {
		t.Fatalf("expected symlinks created")
	}
	target, err := os.Readlink(filepath.Join(labApp, "conversations"))
	if err != nil || !strings.HasSuffix(target, "conversations") {
		t.Fatalf("Readlink = %q, err=%v", target, err)
	}
	if _, err := SetHistoryLinkMode(stateDir, labApp, offApp, ModeSeparate, false); err != nil {
		t.Fatalf("SetHistoryLinkMode separate: %v", err)
	}
	if _, err := os.ReadFile(filepath.Join(labApp, "conversations", "local.pb")); err != nil {
		t.Fatalf("restored separate file missing: %v", err)
	}
}
