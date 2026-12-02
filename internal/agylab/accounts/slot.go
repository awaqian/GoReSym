// SPDX-License-Identifier: MIT

// Package accounts implements an isolated-storage Google multi-account slot manager
// complementing `patch.py --isolate-storage` (never touching plain ~/.gemini/antigravity-cli or aswap).
package accounts

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

// IsolatedSlotTargets enumerates the isolated storage files produced by `patch.py --isolate-storage`.
// Default names: account="agy-lab-cli", fallback=".agy-cli", plugin="agy-lab-cli.plugins".
type IsolatedSlotTargets struct {
	FallbackDirName string // default ".agy-cli"
	AppDataDirName  string // default "agy-lab-cli"
	HomeDir         string
	StateDir        string
}

// DefaultIsolatedTargets resolves isolated storage paths strictly separate from ~/.gemini/antigravity-cli.
func DefaultIsolatedTargets(stateDir string) IsolatedSlotTargets {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.TempDir()
	}
	return IsolatedSlotTargets{
		FallbackDirName: ".agy-cli",
		AppDataDirName:  "agy-lab-cli",
		HomeDir:         home,
		StateDir:        stateDir,
	}
}

// TokenFilePaths returns the candidate isolated token files written by `--isolate-storage` + AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1.
func (t IsolatedSlotTargets) TokenFilePaths() []string {
	var paths []string
	if t.StateDir != "" && t.AppDataDirName != "" {
		paths = append(paths, filepath.Join(t.StateDir, "gemini", t.AppDataDirName, "antigravity-oauth-token"))
	}
	if t.HomeDir != "" && t.FallbackDirName != "" {
		paths = append(paths,
			filepath.Join(t.HomeDir, t.FallbackDirName, "jetski-standalone-oauth-token"),
			filepath.Join(t.HomeDir, t.FallbackDirName, "antigravity-oauth-token"),
		)
	}
	return paths
}

// ReadActiveSlot reads the currently active isolated Google credential JSON payload (if present).
func (t IsolatedSlotTargets) ReadActiveSlot() (string, string, error) {
	for _, p := range t.TokenFilePaths() {
		raw, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", "", err
		}
		s := strings.TrimSpace(string(raw))
		if s != "" && s != "null" {
			return s, p, nil
		}
	}
	return "", "", nil
}

// WriteActiveSlot atomically writes credential JSON to the isolated storage targets (0600).
func (t IsolatedSlotTargets) WriteActiveSlot(payload string) error {
	paths := t.TokenFilePaths()
	if len(paths) == 0 {
		return errors.New("no isolated storage target paths configured")
	}
	// Primary CLI isolated path + fallback path
	if len(paths) > 2 {
		paths = paths[:2]
	}
	for _, p := range paths {
		if err := config.AtomicWriteFile(p, []byte(strings.TrimSpace(payload)+"\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// ClearActiveSlot removes active token files in isolated storage without touching host ~/.gemini/antigravity-cli.
func (t IsolatedSlotTargets) ClearActiveSlot() error {
	for _, p := range t.TokenFilePaths() {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
