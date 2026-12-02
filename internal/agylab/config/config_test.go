// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConnectionsAndMode(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGY_LAB_NO_KEYRING", "1")

	file, err := InitConnections(dir)
	if err != nil {
		t.Fatalf("InitConnections: %v", err)
	}
	if _, err := InitConnections(dir); err == nil {
		t.Fatalf("expected second InitConnections to fail")
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("connections.json mode = %v, err=%v", info.Mode().Perm(), err)
	}
	conns, err := LoadConnections(dir)
	if err != nil || len(conns) != 1 || conns[0].ID != "example" {
		t.Fatalf("LoadConnections = %+v, err=%v", conns, err)
	}

	if mode, err := ReadMode(dir); err != nil || mode != "local" {
		t.Fatalf("ReadMode = %q,%v", mode, err)
	}
	if err := WriteMode(dir, "google"); err != nil {
		t.Fatalf("WriteMode: %v", err)
	}
	if mode, err := ReadMode(dir); err != nil || mode != "google" {
		t.Fatalf("ReadMode after write = %q,%v", mode, err)
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	if got, err := NormalizeBaseURL("https://api.openai.com/v1/"); err != nil || got != "https://api.openai.com/v1" {
		t.Fatalf("https failed: %q,%v", got, err)
	}
	if _, err := NormalizeBaseURL("http://api.openai.com/v1"); err == nil {
		t.Fatalf("expected public http to be rejected")
	}
	if got, err := NormalizeBaseURL("http://127.0.0.1:8080/v1/"); err != nil || got != "http://127.0.0.1:8080/v1" {
		t.Fatalf("loopback http failed: %q,%v", got, err)
	}
}

func TestSealUnsealAndLock(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGY_LAB_NO_KEYRING", "1")

	secret := []byte(`{"token":"synthetic-value"}`)
	enc, err := Seal(dir, secret)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	dec, err := Unseal(dir, enc)
	if err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	if string(dec) != string(secret) {
		t.Fatalf("Unseal = %q, want %q", dec, secret)
	}
	keyPath := filepath.Join(dir, keyFileName)
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("keyfile perm = %v, err=%v", info.Mode().Perm(), err)
	}

	ran := false
	if err := WithFileLock(filepath.Join(dir, "target"), func() error {
		ran = true
		return nil
	}); err != nil || !ran {
		t.Fatalf("WithFileLock: ran=%v err=%v", ran, err)
	}
}
