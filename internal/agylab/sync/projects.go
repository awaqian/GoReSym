// SPDX-License-Identifier: MIT

package sync

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

// MergeProjects safely merges non-conflicting <id>.json project files from srcDir into dstDir,
// resolving case-insensitive project name collisions by appending " 2", " 3", etc.
func MergeProjects(srcDir, dstDir string, dryRun bool) (added []string, err error) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if !dryRun {
		if err := config.EnsureDir(dstDir); err != nil {
			return nil, err
		}
	}

	usedNames := map[string]bool{}
	existingFiles := map[string]bool{}
	if dstEntries, err := os.ReadDir(dstDir); err == nil {
		for _, de := range dstEntries {
			if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
				continue
			}
			existingFiles[de.Name()] = true
			if raw, rErr := os.ReadFile(filepath.Join(dstDir, de.Name())); rErr == nil {
				var p map[string]any
				if json.Unmarshal(raw, &p) == nil {
					if nm, _ := p["name"].(string); strings.TrimSpace(nm) != "" {
						usedNames[strings.ToLower(strings.TrimSpace(nm))] = true
					}
				}
			}
		}
	}

	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		if existingFiles[name] {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(srcDir, name))
		if rErr != nil {
			continue
		}
		var proj map[string]any
		if json.Unmarshal(raw, &proj) != nil {
			continue
		}
		id, _ := proj["id"].(string)
		if id != "" && id != strings.TrimSuffix(name, ".json") {
			continue
		}
		if projName, ok := proj["name"].(string); ok && strings.TrimSpace(projName) != "" {
			base := strings.TrimSpace(projName)
			candidate := base
			suffix := 2
			for usedNames[strings.ToLower(candidate)] {
				candidate = fmt.Sprintf("%s %d", base, suffix)
				suffix++
			}
			usedNames[strings.ToLower(candidate)] = true
			if candidate != base {
				proj["name"] = candidate
				raw, _ = json.MarshalIndent(proj, "", "  ")
				raw = append(raw, '\n')
			}
		}
		dstFile := filepath.Join(dstDir, name)
		if !dryRun {
			if err := config.AtomicWriteFile(dstFile, raw, 0o600); err != nil {
				return added, err
			}
		}
		added = append(added, dstFile)
	}
	return added, nil
}
