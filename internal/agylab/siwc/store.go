// SPDX-License-Identifier: MIT

package siwc

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

const (
	AccountsIndexFile = "chatgpt-accounts.json"
	DefaultSlotID     = "default"
)

// Credentials holds active OAuth access and refresh tokens (never logged or exported raw).
type Credentials struct {
	AccessToken       string `json:"accessToken"`
	RefreshToken      string `json:"refreshToken"`
	ExpiresAt         int64  `json:"expiresAt"` // unix ms
	EarliestRefreshAt int64  `json:"earliestRefreshAt,omitempty"`
}

// Identity holds non-secret ChatGPT account profile metadata.
type Identity struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}

// PendingRefresh records rotated refresh tokens before final ID verification completes.
type PendingRefresh struct {
	RefreshToken      string `json:"refreshToken"`
	AccessToken       string `json:"accessToken,omitempty"`
	ExpiresAt         int64  `json:"expiresAt,omitempty"`
	EarliestRefreshAt int64  `json:"earliestRefreshAt,omitempty"`
}

// AccountState is the decrypted payload of chatgpt-siwc[-<id>].json.
type AccountState struct {
	Status         string          `json:"status"` // "connected", "disconnected", "reauth_required"
	ClientID       string          `json:"clientId,omitempty"`
	HostID         string          `json:"hostId,omitempty"`
	Subject        string          `json:"subject,omitempty"`
	Identity       *Identity       `json:"identity,omitempty"`
	Scopes         []string        `json:"scopes"`
	Credentials    *Credentials    `json:"credentials,omitempty"`
	PendingRefresh *PendingRefresh `json:"pendingRefresh,omitempty"`
}

// AccountIndex tracks registered ChatGPT subscription account slots in chatgpt-accounts.json.
type AccountIndex struct {
	Version int      `json:"version"`
	Active  string   `json:"active"`
	IDs     []string `json:"ids"`
}

// AccountSummary is a safe status summary without secret tokens.
type AccountSummary struct {
	ID      string `json:"id"`
	Active  bool   `json:"active"`
	Status  string `json:"status"`
	Sharing bool   `json:"sharing"`
	Subject string `json:"subject,omitempty"`
	Email   string `json:"email,omitempty"`
	Name    string `json:"name,omitempty"`
}

func chatgptDir(stateDir string) string {
	return filepath.Join(stateDir, "chatgpt")
}

func indexPath(stateDir string) string {
	return filepath.Join(chatgptDir(stateDir), AccountsIndexFile)
}

func accountFilePath(stateDir, id string) string {
	if id == "" || id == DefaultSlotID {
		return filepath.Join(chatgptDir(stateDir), "chatgpt-siwc.json")
	}
	safe := strings.NewReplacer("/", "_", "\\", "_", "..", "_").Replace(id)
	return filepath.Join(chatgptDir(stateDir), fmt.Sprintf("chatgpt-siwc-%s.json", safe))
}

func readIndex(stateDir string) (AccountIndex, error) {
	p := indexPath(stateDir)
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return AccountIndex{Version: 1}, nil
		}
		return AccountIndex{}, err
	}
	var idx AccountIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return AccountIndex{}, err
	}
	if idx.Version == 0 {
		idx.Version = 1
	}
	return idx, nil
}

func writeIndex(stateDir string, idx AccountIndex) error {
	if idx.Version == 0 {
		idx.Version = 1
	}
	b, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(indexPath(stateDir), append(b, '\n'), 0o600)
}

func readAccountState(stateDir, id string) (AccountState, error) {
	p := accountFilePath(stateDir, id)
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return AccountState{Status: "disconnected", Scopes: []string{}}, nil
		}
		return AccountState{}, err
	}
	var env config.SealedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Version != 1 || env.Encrypted == "" {
		return AccountState{}, fmt.Errorf("invalid sealed chatgpt account file %s", p)
	}
	pt, err := config.Unseal(stateDir, env.Encrypted)
	if err != nil {
		return AccountState{}, err
	}
	var st AccountState
	if err := json.Unmarshal(pt, &st); err != nil {
		return AccountState{}, err
	}
	if st.Scopes == nil {
		st.Scopes = []string{}
	}
	return st, nil
}

func writeAccountState(stateDir, id string, st AccountState) error {
	if st.Scopes == nil {
		st.Scopes = []string{}
	}
	pt, err := json.Marshal(st)
	if err != nil {
		return err
	}
	enc, err := config.Seal(stateDir, pt)
	if err != nil {
		return err
	}
	b, err := json.Marshal(config.SealedEnvelope{Version: 1, Encrypted: enc})
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(accountFilePath(stateDir, id), append(b, '\n'), 0o600)
}

func newAccountID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
