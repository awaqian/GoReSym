// SPDX-License-Identifier: MIT

package siwc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func signTestJWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	clmJSON, _ := json.Marshal(claims)
	msg := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	h := sha256.Sum256([]byte(msg))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return msg + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestSIWCPKCELoginRefreshAndRevoke(t *testing.T) {
	t.Setenv("AGY_LAB_NO_KEYRING", "1")
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "test-kid-1"
	const issuedClientID = "dyn_client_test"
	const sub = "user_sub_123"

	var srv *httptest.Server
	revoked := false
	refreshCount := 0
	var lastNonce string

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(ProviderMetadata{
				Issuer:                srv.URL,
				AuthorizationEndpoint: srv.URL + "/authorize",
				TokenEndpoint:         srv.URL + "/oauth/token",
				JWKSURI:               srv.URL + "/jwks.json",
				RevocationEndpoint:    srv.URL + "/oauth/revoke",
			})
		case "/jwks.json":
			_ = json.NewEncoder(w).Encode(JWKSet{Keys: []JWK{{
				Kty: "RSA", Kid: kid, Alg: "RS256", Use: "sig",
				N: base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
				E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
			}}})
		case "/oauth/token":
			_ = r.ParseForm()
			gt := r.Form.Get("grant_type")
			now := time.Now().Unix()
			if gt == "authorization_code" {
				idTok := signTestJWT(t, priv, kid, map[string]any{
					"iss": srv.URL, "aud": issuedClientID, "sub": sub,
					"nonce": lastNonce, "email": "alice@example.com", "name": "Alice",
					"iat": now, "exp": now + 3600,
				})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "mock-access-1",
					"refresh_token": "mock-refresh-1",
					"id_token":      idTok,
					"scope":         RequestedScopes,
					"expires_in":    1, // expires immediately so next GetAccessToken triggers refresh!
				})
				return
			}
			if gt == "refresh_token" {
				refreshCount++
				idTok := signTestJWT(t, priv, kid, map[string]any{
					"iss": srv.URL, "aud": issuedClientID, "sub": sub,
					"email": "alice@example.com", "name": "Alice",
					"iat": now, "exp": now + 3600,
				})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  fmt.Sprintf("mock-access-refreshed-%d", refreshCount),
					"refresh_token": "mock-refresh-2",
					"id_token":      idTok,
					"expires_in":    3600,
				})
				return
			}
			http.Error(w, "bad grant", 400)
		case "/oauth/revoke":
			revoked = true
			w.WriteHeader(200)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	client := NewClient(stateDir)
	client.Issuer = srv.URL

	sess, err := client.BeginLogin(context.Background(), nil, "alice@example.com")
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	defer sess.Close()
	u, _ := url.Parse(sess.AuthURL)
	lastNonce = u.Query().Get("nonce")
	if u.Query().Get("code_challenge_method") != "S256" || u.Query().Get("client_id") != DynamicClientID {
		t.Fatalf("unexpected auth URL query: %s", sess.AuthURL)
	}

	// Simulate browser hitting loopback callback
	cbURL := fmt.Sprintf("%s?code=authcode_1&state=%s&client_id=%s", sess.RedirectURI, url.QueryEscape(sess.State), issuedClientID)
	cbResp, err := http.Get(cbURL)
	if err != nil || cbResp.StatusCode != 200 {
		t.Fatalf("callback failed: %v err=%v", cbResp, err)
	}
	_ = cbResp.Body.Close()

	summary, err := sess.WaitAndExchange(context.Background(), nil)
	if err != nil {
		t.Fatalf("WaitAndExchange: %v", err)
	}
	if !summary.Sharing || summary.Email != "alice@example.com" {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	// Verify file permissions 0600 and encrypted on disk
	accFile := filepath.Join(stateDir, "chatgpt", "chatgpt-siwc.json")
	if info, err := os.Stat(accFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("chatgpt-siwc.json mode = %v err=%v", info.Mode().Perm(), err)
	}
	rawDisk, _ := os.ReadFile(accFile)
	if strings.Contains(string(rawDisk), "mock-access-1") || strings.Contains(string(rawDisk), "mock-refresh-1") {
		t.Fatalf("plaintext token leaked on disk: %s", rawDisk)
	}

	// GetAccessToken should refresh since expires_in was 1s (< 60s early margin)
	tok, err := client.GetAccessToken(context.Background())
	if err != nil || tok != "mock-access-refreshed-1" || refreshCount != 1 {
		t.Fatalf("GetAccessToken = %q, refreshCount=%d, err=%v", tok, refreshCount, err)
	}

	// Logout revokes token
	if err := client.Logout(context.Background(), ""); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if !revoked {
		t.Fatalf("expected revocation endpoint call on logout")
	}
}
