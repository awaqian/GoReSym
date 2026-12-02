// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	keyringService = "agy-lab-cli"
	keyringAccount = "credential-key"
	keyFileName    = "credential-key.hex"
	sealVersion    = byte(1)
)

// SealedEnvelope matches agy-lab's { version: 1, encrypted: base64 } container.
type SealedEnvelope struct {
	Version   int    `json:"version"`
	Encrypted string `json:"encrypted"`
}

// Seal encrypts plaintext using AES-256-GCM with the machine/keyring master key.
// Wire format: [0x01 | 12-byte IV | ciphertext+16-byte GCM tag], base64-encoded.
func Seal(stateDir string, plaintext []byte) (string, error) {
	key, err := loadOrCreateMasterKey(stateDir)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nil, iv, plaintext, nil)
	out := make([]byte, 0, 1+len(iv)+len(ciphertext))
	out = append(out, sealVersion)
	out = append(out, iv...)
	out = append(out, ciphertext...)
	return base64.StdEncoding.EncodeToString(out), nil
}

// Unseal decrypts a base64 AES-256-GCM blob produced by Seal.
func Unseal(stateDir, encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("invalid base64 envelope: %w", err)
	}
	if len(raw) < 1+12+16 || raw[0] != sealVersion {
		return nil, errors.New("unsupported sealed envelope version or truncated payload")
	}
	key, err := loadOrCreateMasterKey(stateDir)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	iv := raw[1 : 1+gcm.NonceSize()]
	ct := raw[1+gcm.NonceSize():]
	pt, err := gcm.Open(nil, iv, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt sealed payload: %w", err)
	}
	return pt, nil
}

func loadOrCreateMasterKey(stateDir string) ([]byte, error) {
	if os.Getenv("AGY_LAB_NO_KEYRING") != "1" {
		if k, ok := readOSKeyring(); ok {
			return k, nil
		}
	}
	keyPath := filepath.Join(stateDir, keyFileName)
	if raw, err := os.ReadFile(keyPath); err == nil {
		if k, ok := decodeHexKey(string(raw)); ok {
			return k, nil
		}
	}
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}
	hexKey := hex.EncodeToString(buf[:])
	if os.Getenv("AGY_LAB_NO_KEYRING") != "1" && writeOSKeyring(hexKey) {
		return buf[:], nil
	}
	if err := AtomicWriteFile(keyPath, []byte(hexKey+"\n"), 0o600); err != nil {
		return nil, err
	}
	return buf[:], nil
}

func decodeHexKey(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, false
	}
	return b, true
}

func readOSKeyring() ([]byte, bool) {
	switch runtime.GOOS {
	case "linux":
		bin, err := exec.LookPath("secret-tool")
		if err != nil {
			return nil, false
		}
		out, err := exec.Command(bin, "lookup", "service", keyringService, "account", keyringAccount).Output()
		if err != nil {
			return nil, false
		}
		return decodeHexKey(string(out))
	case "darwin":
		out, err := exec.Command("/usr/bin/security", "find-generic-password", "-w", "-s", keyringService, "-a", keyringAccount).Output()
		if err != nil {
			return nil, false
		}
		return decodeHexKey(string(out))
	default:
		return nil, false
	}
}

func writeOSKeyring(hexKey string) bool {
	switch runtime.GOOS {
	case "linux":
		bin, err := exec.LookPath("secret-tool")
		if err != nil {
			return false
		}
		cmd := exec.Command(bin, "store", "--label=AGY Lab Credential Key", "service", keyringService, "account", keyringAccount)
		cmd.Stdin = strings.NewReader(hexKey)
		return cmd.Run() == nil
	case "darwin":
		cmd := exec.Command("/usr/bin/security", "-i")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -s %q -a %q -w %q\n", keyringService, keyringAccount, hexKey))
		return cmd.Run() == nil
	default:
		return false
	}
}
