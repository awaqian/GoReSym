// SPDX-License-Identifier: MIT

// Package config manages AGY Lab state directories, connections.json, mode.json,
// install metadata, file locking, and AES-256-GCM keyring-backed secret sealing.
package config

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	ConnectionsFile = "connections.json"
	ModeFile        = "mode.json"
	InstallFile     = "agylab-install.json"
	SettingsFile    = "agylab-settings.json"
	SIWCResourceURL = "https://api.openai.com/v1"
)

var (
	connIDRe     = regexp.MustCompile(`^[a-z0-9]{1,12}$`)
	apiKeyEnvRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	validEfforts = map[string]bool{"minimal": true, "low": true, "medium": true, "high": true, "xhigh": true, "max": true}
)

// Connection describes a configured third-party or ChatGPT subscription model.
type Connection struct {
	ID               string   `json:"id"`
	Model            string   `json:"model"`
	Label            string   `json:"label,omitempty"`
	Auth             string   `json:"auth,omitempty"`
	BaseURL          string   `json:"baseUrl,omitempty"`
	APIKeyEnv        string   `json:"apiKeyEnv,omitempty"`
	WireAPI          string   `json:"wireApi,omitempty"`
	ContextTokens    int      `json:"contextTokens,omitempty"`
	EffortOverride   []string `json:"effortOverride,omitempty"`
	ReasoningEfforts []string `json:"reasoningEfforts,omitempty"`
	FastMode         bool     `json:"fastMode,omitempty"`
	UltraFastMode    bool     `json:"ultraFastMode,omitempty"`
}

// InstallMeta records patched binary metadata written by `patch.py --with-agylab`.
type InstallMeta struct {
	Binary         string   `json:"binary"`
	Version        string   `json:"version,omitempty"`
	GoogleLogin    bool     `json:"googleLogin"`
	IsolateStorage bool     `json:"isolateStorage"`
	StorageNames   []string `json:"storageNames,omitempty"`
	AgylabPath     string   `json:"agylabPath,omitempty"`
}

// Settings stores optional agylab runtime preferences (e.g. lang).
type Settings struct {
	Lang   string `json:"lang,omitempty"`
	ZhDict string `json:"zhDict,omitempty"`
}

// StateDir returns $AGY_LAB_CLI_HOME or ~/.agy-lab-cli.
func StateDir() string {
	if v := strings.TrimSpace(os.Getenv("AGY_LAB_CLI_HOME")); v != "" {
		abs, err := filepath.Abs(v)
		if err == nil {
			return abs
		}
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), ".agy-lab-cli")
	}
	return filepath.Join(home, ".agy-lab-cli")
}

// DefaultCLIGeminiRoot returns ~/.gemini/antigravity-cli or $ANTIGRAVITY_GEMINI_DIR/antigravity-cli.
func DefaultCLIGeminiRoot() string {
	base := strings.TrimSpace(os.Getenv("ANTIGRAVITY_GEMINI_DIR"))
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			home = os.TempDir()
		}
		base = filepath.Join(home, ".gemini")
	}
	appDir := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONFIG_REL_DIR"))
	if appDir == "" {
		appDir = "antigravity-cli"
	}
	return filepath.Join(base, appDir)
}

// EnsureDir creates dir with 0700 permissions.
func EnsureDir(dir string) error {
	return os.MkdirAll(dir, 0o700)
}

// AtomicWriteFile writes data atomically via a temp file + rename with the given mode.
func AtomicWriteFile(path string, data []byte, mode os.FileMode) error {
	if err := EnsureDir(filepath.Dir(path)); err != nil {
		return err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%x.tmp", path, rnd)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// IsPrivateHost reports whether host is loopback, private RFC1918, link-local, or local resolver name.
func IsPrivateHost(host string) bool {
	h := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(host), "["), "]")
	if h == "" {
		return false
	}
	if h == "localhost" || !strings.Contains(h, ".") ||
		strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".home.arpa") {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// NormalizeBaseURL validates HTTPS (or HTTP only for private/loopback hosts) and strips trailing slashes.
func NormalizeBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid baseUrl: %w", err)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && IsPrivateHost(u.Hostname())) {
		return "", errors.New("baseUrl must use HTTPS (plain HTTP allowed only for loopback/private hosts)")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("baseUrl must not contain credentials, query, or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// InitConnections writes a starter connections.json with mode 0600 if absent.
func InitConnections(stateDir string) (string, error) {
	if err := EnsureDir(stateDir); err != nil {
		return "", err
	}
	file := filepath.Join(stateDir, ConnectionsFile)
	if _, err := os.Stat(file); err == nil {
		return "", fmt.Errorf("connections config already exists: %s", file)
	}
	example := []Connection{{
		ID:        "example",
		Label:     "Example model",
		BaseURL:   "https://example.invalid/v1",
		Model:     "replace-with-model-name",
		APIKeyEnv: "AGY_LAB_MODEL_API_KEY",
	}}
	b, err := json.MarshalIndent(example, "", "  ")
	if err != nil {
		return "", err
	}
	b = append(b, '\n')
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return "", err
	}
	return file, nil
}

// ValidateConnection checks and normalizes a Connection row.
func ValidateConnection(c Connection) (Connection, error) {
	if !connIDRe.MatchString(c.ID) {
		return c, fmt.Errorf("invalid connection id %q (expected 1-12 lowercase alphanumeric chars)", c.ID)
	}
	c.Model = strings.TrimSpace(c.Model)
	if c.Model == "" {
		return c, fmt.Errorf("connection %q missing model", c.ID)
	}
	c.Label = strings.TrimSpace(c.Label)
	if c.Auth != "" && c.Auth != "chatgpt" {
		return c, fmt.Errorf("connection %q unsupported auth %q", c.ID, c.Auth)
	}
	if c.Auth == "chatgpt" {
		if c.BaseURL != "" || c.APIKeyEnv != "" || c.WireAPI != "" {
			return c, fmt.Errorf("chatgpt connection %q must not set baseUrl/apiKeyEnv/wireApi", c.ID)
		}
		c.BaseURL = SIWCResourceURL
	} else {
		if c.FastMode || c.UltraFastMode {
			return c, fmt.Errorf("connection %q speed flags only apply to chatgpt auth", c.ID)
		}
		norm, err := NormalizeBaseURL(c.BaseURL)
		if err != nil {
			return c, fmt.Errorf("connection %q: %w", c.ID, err)
		}
		c.BaseURL = norm
		if c.APIKeyEnv != "" && !apiKeyEnvRe.MatchString(c.APIKeyEnv) {
			return c, fmt.Errorf("connection %q invalid apiKeyEnv %q", c.ID, c.APIKeyEnv)
		}
		if c.WireAPI != "" && c.WireAPI != "chat" && c.WireAPI != "responses" {
			return c, fmt.Errorf("connection %q invalid wireApi %q", c.ID, c.WireAPI)
		}
	}
	if c.ContextTokens != 0 && (c.ContextTokens < 8000 || c.ContextTokens > 10_000_000) {
		return c, fmt.Errorf("connection %q contextTokens must be 8000..10000000", c.ID)
	}
	for _, e := range c.EffortOverride {
		if !validEfforts[e] {
			return c, fmt.Errorf("connection %q invalid effort %q", c.ID, e)
		}
	}
	for _, e := range c.ReasoningEfforts {
		if !validEfforts[e] {
			return c, fmt.Errorf("connection %q invalid effort %q", c.ID, e)
		}
	}
	return c, nil
}

// LoadConnections reads and validates connections.json (empty slice if missing).
func LoadConnections(stateDir string) ([]Connection, error) {
	file := filepath.Join(stateDir, ConnectionsFile)
	raw, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var rows []Connection
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("invalid JSON in %s: %w", file, err)
	}
	seen := make(map[string]bool, len(rows))
	out := make([]Connection, 0, len(rows))
	for _, r := range rows {
		v, err := ValidateConnection(r)
		if err != nil {
			return nil, err
		}
		if seen[v.ID] {
			return nil, fmt.Errorf("duplicate connection id %q", v.ID)
		}
		seen[v.ID] = true
		out = append(out, v)
	}
	return out, nil
}

// SaveConnections validates and atomically writes connections.json with 0600 mode.
func SaveConnections(stateDir string, rows []Connection) error {
	seen := make(map[string]bool, len(rows))
	for _, r := range rows {
		if _, err := ValidateConnection(r); err != nil {
			return err
		}
		if seen[r.ID] {
			return fmt.Errorf("duplicate connection id %q", r.ID)
		}
		seen[r.ID] = true
	}
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWriteFile(filepath.Join(stateDir, ConnectionsFile), append(b, '\n'), 0o600)
}

// ReadMode returns "google" or "local" (default "local").
func ReadMode(stateDir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, ModeFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "local", nil
		}
		return "", err
	}
	var doc struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	if doc.Mode == "google" {
		return "google", nil
	}
	return "local", nil
}

// WriteMode saves "google" or "local" into mode.json (0600).
func WriteMode(stateDir, mode string) error {
	if mode != "google" && mode != "local" {
		return fmt.Errorf("invalid mode %q (expected google or local)", mode)
	}
	b, _ := json.Marshal(struct {
		Mode string `json:"mode"`
	}{Mode: mode})
	return AtomicWriteFile(filepath.Join(stateDir, ModeFile), append(b, '\n'), 0o600)
}

// LoadInstallMeta checks AGY_LAB_INSTALL_JSON, executable dir, and stateDir for agylab-install.json.
func LoadInstallMeta(stateDir string) (InstallMeta, string, error) {
	var candidates []string
	if env := strings.TrimSpace(os.Getenv("AGY_LAB_INSTALL_JSON")); env != "" {
		candidates = append(candidates, env)
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), InstallFile))
	}
	if stateDir != "" {
		candidates = append(candidates, filepath.Join(stateDir, InstallFile))
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var meta InstallMeta
		if err := json.Unmarshal(raw, &meta); err != nil {
			return InstallMeta{}, p, err
		}
		return meta, p, nil
	}
	return InstallMeta{}, "", os.ErrNotExist
}

// LoadSettings reads optional agylab-settings.json.
func LoadSettings(stateDir string) Settings {
	raw, err := os.ReadFile(filepath.Join(stateDir, SettingsFile))
	if err != nil {
		return Settings{}
	}
	var s Settings
	_ = json.Unmarshal(raw, &s)
	return s
}

// SaveSettings atomically saves agylab-settings.json (0600).
func SaveSettings(stateDir string, s Settings) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWriteFile(filepath.Join(stateDir, SettingsFile), append(b, '\n'), 0o600)
}
