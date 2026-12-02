// SPDX-License-Identifier: MIT

// Package sync implements shared config symlinks and safe bidirectional history/project
// synchronization between isolated Lab directories and ~/.gemini.
package sync

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

const (
	ModeFileName = "history-sync.json"
	ModeSeparate = "separate"
	ModeShared   = "shared"
)

var (
	// SharedConfigEntries mirror lab/shared-config.cjs (linked inside gemini/).
	SharedConfigEntries = []struct {
		Rel   string
		IsDir bool
	}{
		{"GEMINI.md", false},
		{"skills", true},
		{filepath.Join("config", "skills"), true},
	}

	// HistoryDirs mirror lab/history-sync.cjs (explicitly excludes conversation_summaries.db).
	HistoryDirs = []string{
		"conversations",
		"brain",
		"annotations",
		"chapter_titles",
		"presence",
	}
)

// SyncReport summarizes actions performed or planned by Sync/Merge/SharedConfig.
type SyncReport struct {
	Mode       string   `json:"mode"`
	DryRun     bool     `json:"dryRun"`
	Copied     []string `json:"copied,omitempty"`
	Linked     []string `json:"linked,omitempty"`
	Skipped    []string `json:"skipped,omitempty"`
	MergedProj []string `json:"mergedProjects,omitempty"`
	BackupDir  string   `json:"backupDir,omitempty"`
}

// ReadHistoryMode reads history-sync.json ("separate" default or "shared").
func ReadHistoryMode(stateDir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, ModeFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ModeSeparate, nil
		}
		return "", err
	}
	var doc struct {
		Mode string `json:"mode"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ModeSeparate, nil
	}
	if doc.Mode == ModeShared {
		return ModeShared, nil
	}
	return ModeSeparate, nil
}

// WriteHistoryMode saves history-sync.json (0600).
func WriteHistoryMode(stateDir, mode string) error {
	if mode != ModeSeparate && mode != ModeShared {
		return fmt.Errorf("invalid history sync mode %q", mode)
	}
	b, _ := json.Marshal(struct {
		Mode string `json:"mode"`
	}{Mode: mode})
	return config.AtomicWriteFile(filepath.Join(stateDir, ModeFileName), append(b, '\n'), 0o600)
}

// EnsureSharedConfig links GEMINI.md, skills, and config/skills from officialGemini into labGemini.
func EnsureSharedConfig(labGemini, officialGemini string, dryRun bool) (SyncReport, error) {
	rep := SyncReport{Mode: "shared-config", DryRun: dryRun}
	for _, item := range SharedConfigEntries {
		src := filepath.Join(officialGemini, item.Rel)
		dst := filepath.Join(labGemini, item.Rel)
		if info, err := os.Lstat(dst); err == nil && info.Mode()&os.ModeSymlink != 0 {
			if target, rErr := os.Readlink(dst); rErr == nil && target == src {
				rep.Skipped = append(rep.Skipped, dst+" (already linked)")
				continue
			}
		}
		if _, err := os.Lstat(src); errors.Is(err, os.ErrNotExist) {
			if info, dErr := os.Lstat(dst); dErr == nil && info.Mode()&os.ModeSymlink == 0 {
				if !dryRun {
					if err := copyOrMoveInto(dst, src, item.IsDir); err != nil {
						return rep, err
					}
				}
			} else if item.IsDir {
				if !dryRun {
					if err := config.EnsureDir(src); err != nil {
						return rep, err
					}
				}
			} else {
				rep.Skipped = append(rep.Skipped, dst+" (source missing)")
				continue
			}
		}
		if !dryRun {
			if err := replaceWithSymlink(src, dst); err != nil {
				return rep, err
			}
		}
		rep.Linked = append(rep.Linked, dst+" -> "+src)
	}
	return rep, nil
}

// SetHistoryLinkMode switches history directories between separate and shared symlink modes with .lab-local backup.
func SetHistoryLinkMode(stateDir, labAppDir, officialAppDir, mode string, dryRun bool) (SyncReport, error) {
	rep := SyncReport{Mode: mode, DryRun: dryRun}
	if mode != ModeShared && mode != ModeSeparate {
		return rep, fmt.Errorf("invalid mode %q", mode)
	}
	pairs := make([][2]string, 0, len(HistoryDirs)+1)
	for _, d := range HistoryDirs {
		pairs = append(pairs, [2]string{filepath.Join(officialAppDir, d), filepath.Join(labAppDir, d)})
	}
	// Sibling config/projects
	pairs = append(pairs, [2]string{
		filepath.Join(filepath.Dir(officialAppDir), "config", "projects"),
		filepath.Join(filepath.Dir(labAppDir), "config", "projects"),
	})

	for _, pair := range pairs {
		src, dst := pair[0], pair[1]
		localBak := dst + ".lab-local"
		if mode == ModeShared {
			if info, err := os.Lstat(dst); err == nil && info.Mode()&os.ModeSymlink != 0 {
				if t, _ := os.Readlink(dst); t == src {
					rep.Skipped = append(rep.Skipped, dst+" (already shared)")
					continue
				}
			}
			if !dryRun {
				if err := config.EnsureDir(src); err != nil {
					return rep, err
				}
				if _, err := os.Lstat(dst); err == nil {
					if _, bErr := os.Lstat(localBak); bErr == nil {
						return rep, fmt.Errorf("both %s and %s exist; resolve manually before linking", dst, localBak)
					}
					if err := os.Rename(dst, localBak); err != nil {
						return rep, err
					}
				}
				if err := replaceWithSymlink(src, dst); err != nil {
					return rep, err
				}
			}
			if strings.HasSuffix(dst, string(filepath.Separator)+"projects") {
				added, err := MergeProjects(localBak, src, dryRun)
				if err != nil {
					return rep, err
				}
				rep.MergedProj = append(rep.MergedProj, added...)
			}
			rep.Linked = append(rep.Linked, dst+" -> "+src)
		} else {
			if info, err := os.Lstat(dst); err == nil && info.Mode()&os.ModeSymlink != 0 {
				if !dryRun {
					_ = os.Remove(dst)
					if _, bErr := os.Lstat(localBak); bErr == nil {
						if err := os.Rename(localBak, dst); err != nil {
							return rep, err
						}
					} else {
						_ = config.EnsureDir(dst)
					}
				}
				rep.Linked = append(rep.Linked, dst+" (restored separate)")
			} else {
				rep.Skipped = append(rep.Skipped, dst+" (already separate)")
			}
		}
	}
	if !dryRun && stateDir != "" {
		if err := WriteHistoryMode(stateDir, mode); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// MergeBidirectional performs safe non-destructive two-way merge between dirA and dirB.
// Conflicting files with identical content are skipped; conflicting differing files are backed up
// to backupDir and the newer mtime wins without silent data loss.
func MergeBidirectional(dirA, dirB, backupDir string, dryRun bool) (SyncReport, error) {
	rep := SyncReport{Mode: "merge", DryRun: dryRun, BackupDir: backupDir}
	if backupDir == "" && !dryRun {
		backupDir = filepath.Join(os.TempDir(), "agylab-sync-backup-"+time.Now().UTC().Format("20060102T150405Z"))
		rep.BackupDir = backupDir
	}
	for _, sub := range HistoryDirs {
		aSub := filepath.Join(dirA, sub)
		bSub := filepath.Join(dirB, sub)
		if err := syncTree(aSub, bSub, sub, backupDir, dryRun, &rep); err != nil {
			return rep, err
		}
	}
	pA := filepath.Join(filepath.Dir(dirA), "config", "projects")
	pB := filepath.Join(filepath.Dir(dirB), "config", "projects")
	if addB, err := MergeProjects(pA, pB, dryRun); err == nil {
		rep.MergedProj = append(rep.MergedProj, addB...)
	} else {
		return rep, err
	}
	if addA, err := MergeProjects(pB, pA, dryRun); err == nil {
		rep.MergedProj = append(rep.MergedProj, addA...)
	} else {
		return rep, err
	}
	return rep, nil
}

func syncTree(dirA, dirB, relPrefix, backupDir string, dryRun bool, rep *SyncReport) error {
	filesA := collectRelFiles(dirA)
	filesB := collectRelFiles(dirB)
	seen := map[string]bool{}
	for k := range filesA {
		seen[k] = true
	}
	for k := range filesB {
		seen[k] = true
	}
	for rel := range seen {
		infoA, okA := filesA[rel]
		infoB, okB := filesB[rel]
		pA := filepath.Join(dirA, rel)
		pB := filepath.Join(dirB, rel)
		switch {
		case okA && !okB:
			if !dryRun {
				if err := copyFilePreserve(pA, pB, infoA.ModTime()); err != nil {
					return err
				}
			}
			rep.Copied = append(rep.Copied, pA+" -> "+pB)
		case okB && !okA:
			if !dryRun {
				if err := copyFilePreserve(pB, pA, infoB.ModTime()); err != nil {
					return err
				}
			}
			rep.Copied = append(rep.Copied, pB+" -> "+pA)
		case okA && okB:
			if sameFileHash(pA, pB) {
				rep.Skipped = append(rep.Skipped, filepath.Join(relPrefix, rel))
				continue
			}
			if infoA.ModTime().After(infoB.ModTime()) {
				if !dryRun {
					if backupDir != "" {
						_ = copyFilePreserve(pB, filepath.Join(backupDir, "B", relPrefix, rel), infoB.ModTime())
					}
					if err := copyFilePreserve(pA, pB, infoA.ModTime()); err != nil {
						return err
					}
				}
				rep.Copied = append(rep.Copied, pA+" -> "+pB+" (newer)")
			} else if infoB.ModTime().After(infoA.ModTime()) {
				if !dryRun {
					if backupDir != "" {
						_ = copyFilePreserve(pA, filepath.Join(backupDir, "A", relPrefix, rel), infoA.ModTime())
					}
					if err := copyFilePreserve(pB, pA, infoB.ModTime()); err != nil {
						return err
					}
				}
				rep.Copied = append(rep.Copied, pB+" -> "+pA+" (newer)")
			} else {
				rep.Skipped = append(rep.Skipped, filepath.Join(relPrefix, rel)+" (tie)")
			}
		}
	}
	return nil
}

func collectRelFiles(root string) map[string]os.FileInfo {
	out := map[string]os.FileInfo{}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil && info.Mode().IsRegular() {
			out[rel] = info
		}
		return nil
	})
	return out
}

func copyFilePreserve(src, dst string, mtime time.Time) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := config.AtomicWriteFile(dst, raw, 0o600); err != nil {
		return err
	}
	return os.Chtimes(dst, mtime, mtime)
}

func sameFileHash(a, b string) bool {
	ha, okA := fileSHA256(a)
	hb, okB := fileSHA256(b)
	return okA && okB && ha == hb
}

func fileSHA256(p string) (string, bool) {
	f, err := os.Open(p)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func copyOrMoveInto(src, dst string, isDir bool) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if !isDir {
		return copyFilePreserve(src, dst, time.Now())
	}
	for rel, info := range collectRelFiles(src) {
		if err := copyFilePreserve(filepath.Join(src, rel), filepath.Join(dst, rel), info.ModTime()); err != nil {
			return err
		}
	}
	return nil
}

func replaceWithSymlink(target, linkPath string) error {
	if err := config.EnsureDir(filepath.Dir(linkPath)); err != nil {
		return err
	}
	tmp := linkPath + ".agy-lab-link"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if info, err := os.Lstat(linkPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			_ = os.Remove(linkPath)
		} else {
			_ = os.Rename(linkPath, linkPath+".lab-local")
		}
	}
	return os.Rename(tmp, linkPath)
}
