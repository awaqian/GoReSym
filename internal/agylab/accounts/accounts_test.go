// SPDX-License-Identifier: MIT

package accounts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsolatedMultiAccountSwitchAndEncryption(t *testing.T) {
	t.Setenv("AGY_LAB_NO_KEYRING", "1")
	stateDir := t.TempDir()
	homeDir := t.TempDir()
	targets := IsolatedSlotTargets{
		FallbackDirName: ".agy-cli",
		AppDataDirName:  "agy-lab-cli",
		HomeDir:         homeDir,
		StateDir:        stateDir,
	}
	mgr := NewManager(stateDir, targets)

	restarted := false
	mgr.RestartWith = func(action func() error) error {
		restarted = true
		return action()
	}

	// Build two synthetic isolated Google profiles dynamically
	rt1 := "1//" + strings.Repeat("a", 20)
	rt2 := "1//" + strings.Repeat("b", 20)
	p1 := GoogleProfile{
		AuthMethod:   "consumer",
		IDTokenEmail: "user1@example.com",
		Token:        &GoogleToken{RefreshToken: rt1, AccessToken: "acc-1", TokenType: "Bearer"},
	}
	p2 := GoogleProfile{
		AuthMethod:   "consumer",
		IDTokenEmail: "user2@example.com",
		Token:        &GoogleToken{RefreshToken: rt2, AccessToken: "acc-2", TokenType: "Bearer"},
	}
	importFile := filepath.Join(t.TempDir(), "import.json")
	rawImp, _ := json.Marshal([]GoogleProfile{p1, p2})
	if err := os.WriteFile(importFile, rawImp, 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := mgr.ImportProfiles(importFile)
	if err != nil || n != 2 {
		t.Fatalf("ImportProfiles = %d, err=%v", n, err)
	}

	// Verify encrypted store on disk never contains plaintext refresh tokens
	disk, _ := os.ReadFile(filepath.Join(stateDir, StoreFileName))
	if strings.Contains(string(disk), rt1) || strings.Contains(string(disk), rt2) {
		t.Fatalf("plaintext refresh token leaked in google-accounts.json")
	}

	// Switch to user2 -> must invoke RestartWith and write isolated slot paths only
	if err := mgr.Switch("user2@example.com"); err != nil {
		t.Fatalf("Switch: %v", err)
	}
	if !restarted {
		t.Fatalf("expected RestartWith hook to run")
	}
	slotVal, slotPath, err := targets.ReadActiveSlot()
	if err != nil || !strings.Contains(slotVal, "user2@example.com") {
		t.Fatalf("ReadActiveSlot = %q (%s), err=%v", slotVal, slotPath, err)
	}
	if !strings.Contains(slotPath, "agy-lab-cli") && !strings.Contains(slotPath, ".agy-cli") {
		t.Fatalf("unexpected non-isolated slot path: %s", slotPath)
	}

	// Verify tokeninfo & refresh against mock server
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"email": "user2@example.com", "email_verified": true})
	}))
	defer srv.Close()
	mgr.TokenInfoEP = srv.URL
	status, err := mgr.VerifyOrRefresh(context.Background(), "user2@example.com")
	if err != nil || status != "verified" {
		t.Fatalf("VerifyOrRefresh = %q, err=%v", status, err)
	}

	// Reject API key import
	badFile := filepath.Join(t.TempDir(), "bad.json")
	badKey := "AIza" + strings.Repeat("x", 24)
	_ = os.WriteFile(badFile, []byte(`{"auth_method":"consumer","id_token_email":"bad@example.com","token":{"refresh_token":"`+badKey+`"}}`), 0o600)
	if _, err := mgr.ImportProfiles(badFile); err == nil {
		t.Fatalf("expected API key import to be rejected")
	}
}
