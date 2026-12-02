// SPDX-License-Identifier: MIT

package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

const StoreFileName = "google-accounts.json"

// GoogleToken mirrors the token JSON schema stored by agy / Antigravity LS.
type GoogleToken struct {
	AccessToken  string `json:"access_token,omitempty"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type,omitempty"`
	Expiry       string `json:"expiry,omitempty"`
}

// GoogleProfile mirrors the isolated slot payload JSON.
type GoogleProfile struct {
	AuthMethod   string       `json:"auth_method"`
	IDTokenEmail string       `json:"id_token_email"`
	IDToken      string       `json:"id_token,omitempty"`
	Token        *GoogleToken `json:"token"`
}

// SavedAccount is one encrypted slot record in google-accounts.json.
type SavedAccount struct {
	Email              string `json:"email"`
	Value              string `json:"value"` // JSON GoogleProfile
	PendingRefresh     string `json:"pendingRefreshToken,omitempty"`
	NativeVerifiedAtMs int64  `json:"nativeVerifiedAt,omitempty"`
}

// AccountInfo is a safe status view without raw tokens.
type AccountInfo struct {
	Email        string `json:"email"`
	Current      bool   `json:"current"`
	HasAccess    bool   `json:"hasAccess"`
	Expiry       string `json:"expiry,omitempty"`
	NeedsRefresh bool   `json:"needsRefresh,omitempty"`
}

// Manager manages encrypted Google accounts for isolated storage (`patch.py --isolate-storage`).
type Manager struct {
	StateDir    string
	Targets     IsolatedSlotTargets
	TokenInfoEP string
	OAuthEP     string
	ClientID    string
	ClientSec   string
	HTTPClient  *http.Client
	RestartWith func(action func() error) error
}

// NewManager constructs an isolated-storage Google account manager.
func NewManager(stateDir string, targets IsolatedSlotTargets) *Manager {
	return &Manager{
		StateDir:    stateDir,
		Targets:     targets,
		TokenInfoEP: "https://oauth2.googleapis.com/tokeninfo",
		OAuthEP:     "https://oauth2.googleapis.com/token",
		HTTPClient:  &http.Client{Timeout: 10 * time.Second},
	}
}

func (m *Manager) storePath() string {
	return filepath.Join(m.StateDir, StoreFileName)
}

func (m *Manager) readStore() ([]SavedAccount, error) {
	raw, err := os.ReadFile(m.storePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var env config.SealedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Version != 1 || env.Encrypted == "" {
		return nil, errors.New("unreadable google-accounts.json envelope")
	}
	pt, err := config.Unseal(m.StateDir, env.Encrypted)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Accounts []SavedAccount `json:"accounts"`
	}
	if err := json.Unmarshal(pt, &doc); err != nil {
		return nil, err
	}
	return doc.Accounts, nil
}

func (m *Manager) writeStore(accounts []SavedAccount) error {
	doc := struct {
		Accounts []SavedAccount `json:"accounts"`
	}{Accounts: accounts}
	pt, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	enc, err := config.Seal(m.StateDir, pt)
	if err != nil {
		return err
	}
	b, err := json.Marshal(config.SealedEnvelope{Version: 1, Encrypted: enc})
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(m.storePath(), append(b, '\n'), 0o600)
}

// ParseProfile validates a slot credential JSON payload (rejecting API keys, ya29 access-only, or pending_oauth).
func ParseProfile(raw string) (GoogleProfile, error) {
	var p GoogleProfile
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return GoogleProfile{}, fmt.Errorf("invalid Google credential JSON: %w", err)
	}
	if p.AuthMethod != "" && p.AuthMethod != "consumer" {
		return GoogleProfile{}, fmt.Errorf("unsupported auth_method %q (expected consumer)", p.AuthMethod)
	}
	if p.IDTokenEmail == "" || p.Token == nil || p.Token.RefreshToken == "" {
		return GoogleProfile{}, errors.New("credential missing id_token_email or token.refresh_token")
	}
	if strings.HasPrefix(p.Token.RefreshToken, "AIza") || strings.HasPrefix(p.Token.RefreshToken, "ya29.") {
		return GoogleProfile{}, errors.New("API keys and short-lived access tokens cannot be saved as refresh credentials")
	}
	if p.AuthMethod == "" {
		p.AuthMethod = "consumer"
	}
	return p, nil
}

// SaveCurrent reads the active isolated slot and saves/updates it in google-accounts.json.
func (m *Manager) SaveCurrent() (string, error) {
	raw, _, err := m.Targets.ReadActiveSlot()
	if err != nil {
		return "", err
	}
	if raw == "" {
		return "", errors.New("no active login found in isolated storage")
	}
	p, err := ParseProfile(raw)
	if err != nil {
		return "", err
	}
	err = config.WithFileLock(m.storePath(), func() error {
		accts, err := m.readStore()
		if err != nil {
			return err
		}
		accts = upsertAccount(accts, p.IDTokenEmail, raw)
		return m.writeStore(accts)
	})
	return p.IDTokenEmail, err
}

// List syncs the current isolated slot and returns non-secret summaries of all stored slots.
func (m *Manager) List() ([]AccountInfo, error) {
	var currentEmail string
	if raw, _, err := m.Targets.ReadActiveSlot(); err == nil && raw != "" {
		if p, err := ParseProfile(raw); err == nil {
			currentEmail = p.IDTokenEmail
			_ = config.WithFileLock(m.storePath(), func() error {
				accts, err := m.readStore()
				if err != nil {
					return err
				}
				return m.writeStore(upsertAccount(accts, p.IDTokenEmail, raw))
			})
		}
	}
	accts, err := m.readStore()
	if err != nil {
		return nil, err
	}
	out := make([]AccountInfo, 0, len(accts))
	for _, a := range accts {
		p, err := ParseProfile(a.Value)
		info := AccountInfo{
			Email:   a.Email,
			Current: currentEmail != "" && strings.EqualFold(a.Email, currentEmail),
		}
		if err == nil && p.Token != nil {
			info.HasAccess = p.Token.AccessToken != ""
			info.Expiry = p.Token.Expiry
			if !info.HasAccess || isExpiredSoon(p.Token.Expiry, 5*time.Minute) {
				info.NeedsRefresh = true
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// Switch atomically swaps the active isolated storage slot to email (using RestartWith if supervised).
func (m *Manager) Switch(email string) error {
	var targetVal string
	err := config.WithFileLock(m.storePath(), func() error {
		accts, err := m.readStore()
		if err != nil {
			return err
		}
		if raw, _, rErr := m.Targets.ReadActiveSlot(); rErr == nil && raw != "" {
			if p, pErr := ParseProfile(raw); pErr == nil {
				accts = upsertAccount(accts, p.IDTokenEmail, raw)
				_ = m.writeStore(accts)
			}
		}
		for _, a := range accts {
			if strings.EqualFold(a.Email, email) {
				targetVal = a.Value
				break
			}
		}
		if targetVal == "" {
			return fmt.Errorf("account %q not found in isolated store", email)
		}
		return nil
	})
	if err != nil {
		return err
	}
	apply := func() error {
		return m.Targets.WriteActiveSlot(targetVal)
	}
	if m.RestartWith != nil {
		return m.RestartWith(apply)
	}
	return apply()
}

// Remove deletes an account from google-accounts.json (and clears active slot if it matches).
func (m *Manager) Remove(email string) error {
	return config.WithFileLock(m.storePath(), func() error {
		accts, err := m.readStore()
		if err != nil {
			return err
		}
		var kept []SavedAccount
		found := false
		for _, a := range accts {
			if strings.EqualFold(a.Email, email) {
				found = true
				continue
			}
			kept = append(kept, a)
		}
		if !found {
			return fmt.Errorf("account %q not found", email)
		}
		if raw, _, err := m.Targets.ReadActiveSlot(); err == nil && raw != "" {
			if p, err := ParseProfile(raw); err == nil && strings.EqualFold(p.IDTokenEmail, email) {
				_ = m.Targets.ClearActiveSlot()
			}
		}
		return m.writeStore(kept)
	})
}

// ImportProfiles validates and imports JSON profile(s) from path (object, array, or {accounts: [...]}).
func (m *Manager) ImportProfiles(path string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	if len(raw) > 1<<20 {
		return 0, errors.New("import file exceeds 1 MiB limit")
	}
	var candidates []GoogleProfile
	var single GoogleProfile
	if json.Unmarshal(raw, &single) == nil && single.IDTokenEmail != "" {
		candidates = append(candidates, single)
	} else {
		var arr []GoogleProfile
		if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
			candidates = arr
		} else {
			var wrapped struct {
				Accounts []json.RawMessage `json:"accounts"`
			}
			if json.Unmarshal(raw, &wrapped) == nil && len(wrapped.Accounts) > 0 {
				for _, item := range wrapped.Accounts {
					var p GoogleProfile
					if json.Unmarshal(item, &p) == nil {
						candidates = append(candidates, p)
					} else {
						var sa SavedAccount
						if json.Unmarshal(item, &sa) == nil && sa.Value != "" {
							if p2, err := ParseProfile(sa.Value); err == nil {
								candidates = append(candidates, p2)
							}
						}
					}
				}
			}
		}
	}
	if len(candidates) == 0 {
		return 0, errors.New("no valid Google profiles found in import file")
	}
	imported := 0
	err = config.WithFileLock(m.storePath(), func() error {
		accts, err := m.readStore()
		if err != nil {
			return err
		}
		for _, c := range candidates {
			b, _ := json.Marshal(c)
			p, pErr := ParseProfile(string(b))
			if pErr != nil {
				return pErr
			}
			accts = upsertAccount(accts, p.IDTokenEmail, string(b))
			imported++
		}
		return m.writeStore(accts)
	})
	return imported, err
}

// ExportProfiles writes all saved profiles to outPath with 0600 permissions (refusing overwrite).
func (m *Manager) ExportProfiles(outPath string) (int, error) {
	accts, err := m.readStore()
	if err != nil {
		return 0, err
	}
	var profiles []GoogleProfile
	for _, a := range accts {
		if p, err := ParseProfile(a.Value); err == nil {
			profiles = append(profiles, p)
		}
	}
	b, err := json.MarshalIndent(map[string]any{"accounts": profiles}, "", "  ")
	if err != nil {
		return 0, err
	}
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return 0, err
	}
	return len(profiles), nil
}

// VerifyOrRefresh checks access_token via Google tokeninfo, or refreshes if OAuth client credentials are configured.
func (m *Manager) VerifyOrRefresh(ctx context.Context, email string) (string, error) {
	var acct *SavedAccount
	accts, err := m.readStore()
	if err != nil {
		return "", err
	}
	for i := range accts {
		if strings.EqualFold(accts[i].Email, email) {
			acct = &accts[i]
			break
		}
	}
	if acct == nil {
		return "", fmt.Errorf("account %q not found", email)
	}
	p, err := ParseProfile(acct.Value)
	if err != nil {
		return "", err
	}
	client := m.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	if m.ClientID != "" && m.ClientSec != "" && (p.Token.AccessToken == "" || isExpiredSoon(p.Token.Expiry, 5*time.Minute)) {
		form := url.Values{}
		form.Set("client_id", m.ClientID)
		form.Set("client_secret", m.ClientSec)
		form.Set("refresh_token", p.Token.RefreshToken)
		form.Set("grant_type", "refresh_token")
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.OAuthEP, strings.NewReader(form.Encode()))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("OAuth refresh HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var tr struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			ExpiresIn    int64  `json:"expires_in"`
		}
		if err := json.Unmarshal(body, &tr); err != nil {
			return "", err
		}
		p.Token.AccessToken = tr.AccessToken
		if tr.RefreshToken != "" {
			p.Token.RefreshToken = tr.RefreshToken
		}
		p.Token.Expiry = time.Now().UTC().Add(time.Duration(tr.ExpiresIn) * time.Second).Format(time.RFC3339)
		b, _ := json.Marshal(p)
		_ = config.WithFileLock(m.storePath(), func() error {
			cur, _ := m.readStore()
			return m.writeStore(upsertAccount(cur, p.IDTokenEmail, string(b)))
		})
		return "refreshed", nil
	}
	if p.Token.AccessToken == "" {
		return "", errors.New("no access_token and no OAuth client configured for direct refresh")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.TokenInfoEP, strings.NewReader(url.Values{"access_token": {p.Token.AccessToken}}.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("tokeninfo HTTP %d", resp.StatusCode)
	}
	return "verified", nil
}

func upsertAccount(accts []SavedAccount, email, val string) []SavedAccount {
	for i := range accts {
		if strings.EqualFold(accts[i].Email, email) {
			accts[i].Email = email
			accts[i].Value = val
			return accts
		}
	}
	return append(accts, SavedAccount{Email: email, Value: val})
}

func isExpiredSoon(expiry string, margin time.Duration) bool {
	if expiry == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, expiry)
	if err != nil {
		return true
	}
	return !t.After(time.Now().UTC().Add(margin))
}
