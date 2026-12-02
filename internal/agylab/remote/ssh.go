// SPDX-License-Identifier: MIT

// Package remote implements SSH remote workspace forwarding (ssh -G parsing, ssh -R
// authenticated proxy gate, stdin credential bootstrap) and WSL workspace helpers.
package remote

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

const (
	ForwardsFileName = "ssh-forwards.json"
	PortMin          = 20000
	PortSpan         = 40000
)

// SSHConfig holds effective parameters parsed from `ssh -G <host>`.
type SSHConfig struct {
	HostName      string `json:"hostname"`
	User          string `json:"user"`
	Port          int    `json:"port"`
	ProxyJump     string `json:"proxyjump,omitempty"`
	ProxyCommand  string `json:"proxycommand,omitempty"`
	AddressFamily string `json:"addressfamily,omitempty"`
	HostKeyAlias  string `json:"hostkeyalias,omitempty"`
}

// ForwardRecord stores persistent remote tunnel port, token, and liveness marker per route key.
type ForwardRecord struct {
	Port   int    `json:"port"`
	Token  string `json:"token"`
	Marker string `json:"marker"`
}

func randRead(b []byte) (int, error) {
	return rand.Read(b)
}

// ParseSSHConfig parses `ssh -G <host>` output into SSHConfig and validates proxy tokens.
func ParseSSHConfig(dump string) (SSHConfig, error) {
	cfg := SSHConfig{Port: 22}
	for _, line := range strings.Split(dump, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		v := strings.TrimSpace(parts[1])
		switch k {
		case "hostname":
			cfg.HostName = strings.ToLower(v)
		case "user":
			cfg.User = v
		case "port":
			p, err := strconv.Atoi(v)
			if err != nil || p <= 0 || p > 65535 {
				return cfg, fmt.Errorf("invalid ssh port %q", v)
			}
			cfg.Port = p
		case "proxyjump":
			if v != "none" {
				if strings.Contains(v, "%") {
					return cfg, errors.New("ssh ProxyJump with %%-tokens is not supported")
				}
				cfg.ProxyJump = v
			}
		case "proxycommand":
			if v != "none" {
				if strings.Contains(v, "%") {
					return cfg, errors.New("ssh ProxyCommand with %%-tokens is not supported")
				}
				cfg.ProxyCommand = v
			}
		case "addressfamily":
			cfg.AddressFamily = v
		case "hostkeyalias":
			if v != "none" {
				cfg.HostKeyAlias = v
			}
		}
	}
	if cfg.HostName == "" || cfg.User == "" {
		return cfg, errors.New("ssh -G output missing hostname or user")
	}
	return cfg, nil
}

// ResolveSSHConfig runs `ssh -G <host>` locally and parses the effective config.
func ResolveSSHConfig(host string) (SSHConfig, error) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return SSHConfig{}, errors.New("ssh binary not found on PATH")
	}
	out, err := exec.Command(sshBin, "-G", host).Output()
	if err != nil {
		return SSHConfig{}, fmt.Errorf("ssh -G %s: %w", host, err)
	}
	return ParseSSHConfig(string(out))
}

// RouteKey returns a canonical SHA-256 route key for an SSHConfig.
func (c SSHConfig) RouteKey() string {
	b, _ := json.Marshal([]any{c.HostName, c.User, c.Port, c.ProxyJump, c.ProxyCommand, c.AddressFamily, c.HostKeyAlias})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:24]
}

// LookupForward reads any persisted forward record for routeKey without creating or mutating state.
func LookupForward(stateDir, routeKey string) (ForwardRecord, bool, error) {
	path := filepath.Join(stateDir, ForwardsFileName)
	store, err := readEncryptedForwards(stateDir, path)
	if err != nil {
		return ForwardRecord{}, false, err
	}
	rec, ok := store[routeKey]
	return rec, ok, nil
}

// GetOrCreateForward loads or allocates a persistent port/token/marker for routeKey in encrypted ssh-forwards.json.
func GetOrCreateForward(stateDir, routeKey string) (ForwardRecord, error) {
	path := filepath.Join(stateDir, ForwardsFileName)
	var rec ForwardRecord
	err := config.WithFileLock(path, func() error {
		store := map[string]ForwardRecord{}
		if raw, rErr := readEncryptedForwards(stateDir, path); rErr == nil {
			store = raw
		}
		if existing, ok := store[routeKey]; ok && existing.Port >= PortMin && existing.Token != "" {
			rec = existing
			return nil
		}
		var rb [4]byte
		_, _ = rand.Read(rb[:])
		port := PortMin + int(uint32(rb[0])<<24|uint32(rb[1])<<16|uint32(rb[2])<<8|uint32(rb[3]))%PortSpan
		rec = ForwardRecord{
			Port:   port,
			Token:  randomHex(32),
			Marker: fmt.Sprintf("%s-%s", randomHex(4), randomHex(4)),
		}
		store[routeKey] = rec
		return writeEncryptedForwards(stateDir, path, store)
	})
	return rec, err
}

// BuildSSHCommandArgs builds the `ssh -R 127.0.0.1:<rport>:127.0.0.1:<gatePort>` arguments.
func BuildSSHCommandArgs(host string, remotePort, gatePort int) []string {
	return []string{
		"-o", "ExitOnForwardFailure=no",
		"-R", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", remotePort, gatePort),
		host,
		"sh", "-s",
	}
}

func readEncryptedForwards(stateDir, path string) (map[string]ForwardRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]ForwardRecord{}, nil
		}
		return nil, err
	}
	if len(raw) == 0 {
		return map[string]ForwardRecord{}, nil
	}
	var env config.SealedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Version != 1 {
		return nil, errors.New("invalid ssh-forwards envelope")
	}
	pt, err := config.Unseal(stateDir, env.Encrypted)
	if err != nil {
		return nil, err
	}
	var out map[string]ForwardRecord
	if err := json.Unmarshal(pt, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func writeEncryptedForwards(stateDir, path string, store map[string]ForwardRecord) error {
	pt, err := json.Marshal(store)
	if err != nil {
		return err
	}
	enc, err := config.Seal(stateDir, pt)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(config.SealedEnvelope{Version: 1, Encrypted: enc})
	return config.AtomicWriteFile(path, append(b, '\n'), 0o600)
}
