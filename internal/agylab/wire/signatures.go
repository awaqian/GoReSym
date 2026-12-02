// SPDX-License-Identifier: MIT

package wire

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

const (
	PlaceholderSignature  = "skip_thought_signature_validator"
	CLISignaturePrefix    = "agy-lab-cli-v1:"
	ReasoningSigPrefix    = "agy-openai-reasoning-v1:"
	maxStoredSignatures   = 5000
)

// SignatureStore persists and conceals OpenAI encrypted reasoning blobs behind
// short validator placeholders or CLI signature IDs.
type SignatureStore struct {
	mu       sync.Mutex
	filePath string
	cliDir   string
}

// NewSignatureStore creates a store backed by filePath (Cloud Code mode) and/or cliDir (CLI REST mode).
func NewSignatureStore(filePath, cliDir string) *SignatureStore {
	return &SignatureStore{filePath: filePath, cliDir: cliDir}
}

// SignatureSession scopes signature concealment and restoration to one conversation.
type SignatureSession struct {
	store         *SignatureStore
	namespace     string
	cliReferences bool
	restoreMap    map[string]string
}

// Track restores concealed signatures in incoming contents and prepares concealment for outgoing parts.
func (s *SignatureStore) Track(connectionID, sessionID string, cliRefs bool, rawContents any) *SignatureSession {
	ns := shortHash(connectionID + "\x00" + sessionID)
	sess := &SignatureSession{
		store:         s,
		namespace:     ns,
		cliReferences: cliRefs,
		restoreMap:    map[string]string{},
	}
	if s == nil {
		return sess
	}
	contents := sliceOfMaps(rawContents)
	for _, c := range contents {
		if role, _ := c["role"].(string); role != "model" && role != "assistant" {
			continue
		}
		for _, p := range sliceOfMaps(c["parts"]) {
			sig, _ := p["thoughtSignature"].(string)
			fc, hasFC := p["functionCall"].(map[string]any)
			if !hasFC || sig == "" {
				continue
			}
			callID, _ := fc["id"].(string)
			if strings.HasPrefix(sig, CLISignaturePrefix) {
				if realSig, ok := s.loadCLI(strings.TrimPrefix(sig, CLISignaturePrefix)); ok {
					p["thoughtSignature"] = realSig
				}
			} else if sig == PlaceholderSignature && callID != "" {
				if realSig, ok := s.lookup(ns, callID); ok {
					p["thoughtSignature"] = realSig
				}
			}
		}
	}
	return sess
}

// Conceal stores real reasoning signatures and replaces them with host-accepted placeholders.
func (ss *SignatureSession) Conceal(parts []map[string]any) {
	if ss == nil || ss.store == nil {
		return
	}
	for _, p := range parts {
		sig, _ := p["thoughtSignature"].(string)
		if sig == "" {
			continue
		}
		if ss.cliReferences {
			id := shortHash(sig)[:32]
			_ = ss.store.saveCLI(id, sig)
			p["thoughtSignature"] = CLISignaturePrefix + id
			continue
		}
		if fc, ok := p["functionCall"].(map[string]any); ok {
			if callID, _ := fc["id"].(string); callID != "" {
				_ = ss.store.save(ss.namespace, callID, sig)
				p["thoughtSignature"] = PlaceholderSignature
			}
		}
	}
}

func (s *SignatureStore) saveCLI(id, sig string) error {
	if s.cliDir == "" {
		return nil
	}
	b, _ := json.Marshal(map[string]string{"signature": sig})
	return config.AtomicWriteFile(filepath.Join(s.cliDir, id+".json"), b, 0o600)
}

func (s *SignatureStore) loadCLI(id string) (string, bool) {
	if s.cliDir == "" || strings.ContainsAny(id, "/\\.") {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join(s.cliDir, id+".json"))
	if err != nil {
		return "", false
	}
	var doc struct {
		Signature string `json:"signature"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Signature == "" {
		return "", false
	}
	return doc.Signature, true
}

type sigEntry struct {
	Key string `json:"key"`
	Sig string `json:"sig"`
}

func (s *SignatureStore) save(ns, callID, sig string) error {
	if s.filePath == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return config.WithFileLock(s.filePath, func() error {
		entries := s.readAllLocked()
		k := ns + ":" + callID
		for i := range entries {
			if entries[i].Key == k {
				entries[i].Sig = sig
				return s.writeAllLocked(entries)
			}
		}
		entries = append(entries, sigEntry{Key: k, Sig: sig})
		if len(entries) > maxStoredSignatures {
			entries = entries[len(entries)-maxStoredSignatures:]
		}
		return s.writeAllLocked(entries)
	})
}

func (s *SignatureStore) lookup(ns, callID string) (string, bool) {
	if s.filePath == "" {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := ns + ":" + callID
	for _, e := range s.readAllLocked() {
		if e.Key == k {
			return e.Sig, true
		}
	}
	return "", false
}

func (s *SignatureStore) readAllLocked() []sigEntry {
	raw, err := os.ReadFile(s.filePath)
	if err != nil {
		return nil
	}
	var entries []sigEntry
	_ = json.Unmarshal(raw, &entries)
	return entries
}

func (s *SignatureStore) writeAllLocked(entries []sigEntry) error {
	b, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(s.filePath, b, 0o600)
}

type reasoningPayload struct {
	Call   map[string]any   `json:"call"`
	Prefix []map[string]any `json:"prefix"`
}

func encodeReasoningSignature(call map[string]any, prefix []map[string]any) (string, error) {
	for _, item := range prefix {
		if item["type"] == "reasoning" {
			if enc, _ := item["encrypted_content"].(string); enc == "" {
				return "", errors.New("model provider did not return encrypted reasoning for tool call")
			}
		}
	}
	b, err := json.Marshal(reasoningPayload{Call: call, Prefix: prefix})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(append([]byte(ReasoningSigPrefix), b...)), nil
}

func decodeReasoningSignature(sig string) (*reasoningPayload, bool) {
	if sig == "" {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return nil, false
	}
	if !strings.HasPrefix(string(raw), ReasoningSigPrefix) {
		return nil, false
	}
	var rp reasoningPayload
	if json.Unmarshal(raw[len(ReasoningSigPrefix):], &rp) != nil {
		return nil, false
	}
	if rp.Call == nil || rp.Call["type"] != "function_call" {
		return nil, false
	}
	return &rp, true
}

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
