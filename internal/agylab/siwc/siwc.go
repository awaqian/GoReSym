// SPDX-License-Identifier: MIT

package siwc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

const (
	DefaultIssuer         = "https://auth.openai.com"
	DefaultResourceURL    = "https://api.openai.com/v1"
	DynamicClientID       = "dynamic_agent_client"
	AgentNameHint         = "AGY Lab"
	SharingScope          = "chatgpt.tokens.use.direct"
	RequestedScopes       = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
	RefreshEarlyMarginMs  = 60_000
)

// ProviderMetadata holds OIDC endpoints discovered from .well-known/openid-configuration.
type ProviderMetadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	RevocationEndpoint    string `json:"revocation_endpoint,omitempty"`
}

// Client manages SIWC OAuth login, token storage, refresh, switching, and logout.
type Client struct {
	StateDir    string
	Issuer      string
	ResourceURL string
	HTTPClient  *http.Client
	Now         func() time.Time
	Meta        *ProviderMetadata

	refreshMu sync.Mutex
}

// NewClient initializes a SIWC client backed by stateDir.
func NewClient(stateDir string) *Client {
	return &Client{
		StateDir:    stateDir,
		Issuer:      DefaultIssuer,
		ResourceURL: DefaultResourceURL,
		HTTPClient:  &http.Client{Timeout: 15 * time.Second},
		Now:         time.Now,
	}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

// DiscoverMetadata fetches and validates same-origin OIDC discovery metadata.
func (c *Client) DiscoverMetadata(ctx context.Context) (ProviderMetadata, error) {
	if c.Meta != nil {
		return *c.Meta, nil
	}
	u := strings.TrimRight(c.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return ProviderMetadata{}, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return ProviderMetadata{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ProviderMetadata{}, fmt.Errorf("OIDC discovery HTTP %d", resp.StatusCode)
	}
	var meta ProviderMetadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&meta); err != nil {
		return ProviderMetadata{}, err
	}
	if meta.Issuer != c.Issuer {
		return ProviderMetadata{}, fmt.Errorf("OIDC issuer mismatch: %q != %q", meta.Issuer, c.Issuer)
	}
	issuerURL, _ := url.Parse(c.Issuer)
	for _, ep := range []string{meta.AuthorizationEndpoint, meta.TokenEndpoint, meta.JWKSURI, meta.RevocationEndpoint} {
		if ep == "" {
			continue
		}
		eu, err := url.Parse(ep)
		if err != nil || eu.Scheme != issuerURL.Scheme || eu.Host != issuerURL.Host {
			return ProviderMetadata{}, fmt.Errorf("OIDC endpoint %q origin mismatch", ep)
		}
	}
	c.Meta = &meta
	return meta, nil
}

// AuthSession represents an in-progress PKCE loopback OAuth authorization request.
type AuthSession struct {
	AuthURL     string
	RedirectURI string
	State       string
	Nonce       string
	Verifier    string
	Client      *Client
	listener    net.Listener
	server      *http.Server
	resultCh    chan callbackResult
}

type callbackResult struct {
	Code     string
	ClientID string
	Err      error
}

// BeginLogin creates PKCE verifier/challenge, binds loopback callback, and constructs auth URL.
func (c *Client) BeginLogin(ctx context.Context, meta *ProviderMetadata, loginHint string) (*AuthSession, error) {
	if meta == nil {
		m, err := c.DiscoverMetadata(ctx)
		if err != nil {
			return nil, err
		}
		meta = &m
	}
	state := randomBase64URL(32)
	nonce := randomBase64URL(32)
	verifier := randomBase64URL(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/auth/callback", port)
	expectedHost := fmt.Sprintf("127.0.0.1:%d", port)

	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", DynamicClientID)
	q.Set("agent_name_hint", AgentNameHint)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", RequestedScopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("resource", c.ResourceURL)
	q.Set("prompt", "consent")
	if loginHint != "" {
		q.Set("login_hint", loginHint)
	}
	authURL := meta.AuthorizationEndpoint + "?" + q.Encode()

	sess := &AuthSession{
		AuthURL:     authURL,
		RedirectURI: redirectURI,
		State:       state,
		Nonce:       nonce,
		Verifier:    verifier,
		Client:      c,
		listener:    ln,
		resultCh:    make(chan callbackResult, 1),
	}
	sess.server = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != expectedHost || r.URL.Path != "/auth/callback" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Security-Policy", "default-src 'none'")

			rq := r.URL.Query()
			gotState := rq.Get("state")
			if subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
				http.Error(w, "State mismatch", http.StatusBadRequest)
				select {
				case sess.resultCh <- callbackResult{Err: errors.New("OAuth state mismatch")}:
				default:
				}
				return
			}
			if errStr := rq.Get("error"); errStr != "" {
				http.Error(w, "Authorization denied", http.StatusBadRequest)
				select {
				case sess.resultCh <- callbackResult{Err: fmt.Errorf("OAuth error: %s", errStr)}:
				default:
				}
				return
			}
			code := rq.Get("code")
			cid := rq.Get("client_id")
			if cid == "" {
				cid = DynamicClientID
			}
			if code == "" {
				http.Error(w, "Missing authorization code", http.StatusBadRequest)
				select {
				case sess.resultCh <- callbackResult{Err: errors.New("missing authorization code")}:
				default:
				}
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<!doctype html><html><body><h2>AGY Lab sign-in complete. You may close this window.</h2></body></html>"))
			select {
			case sess.resultCh <- callbackResult{Code: code, ClientID: cid}:
			default:
			}
		}),
	}
	go func() {
		_ = sess.server.Serve(ln)
	}()
	return sess, nil
}

// WaitAndExchange awaits the OAuth callback, exchanges code for tokens, verifies id_token, and persists encrypted state.
func (s *AuthSession) WaitAndExchange(ctx context.Context, meta *ProviderMetadata) (AccountSummary, error) {
	defer func() {
		if s.server != nil {
			_ = s.server.Close()
		}
	}()
	if meta == nil {
		m, err := s.Client.DiscoverMetadata(ctx)
		if err != nil {
			return AccountSummary{}, err
		}
		meta = &m
	}
	var res callbackResult
	select {
	case <-ctx.Done():
		return AccountSummary{}, ctx.Err()
	case res = <-s.resultCh:
		if res.Err != nil {
			return AccountSummary{}, res.Err
		}
	}
	return s.Client.ExchangeCode(ctx, *meta, res.ClientID, res.Code, s.Verifier, s.RedirectURI, s.Nonce)
}

// Close shuts down the callback server.
func (s *AuthSession) Close() error {
	if s.server != nil {
		return s.server.Close()
	}
	return nil
}

type tokenResponse struct {
	AccessToken       string `json:"access_token"`
	RefreshToken      string `json:"refresh_token"`
	IDToken           string `json:"id_token"`
	Scope             string `json:"scope"`
	ExpiresIn         int64  `json:"expires_in"`
	EarliestRefreshAt int64  `json:"earliest_refresh_at,omitempty"`
}

// ExchangeCode exchanges an authorization code and stores the encrypted ChatGPT account slot.
func (c *Client) ExchangeCode(ctx context.Context, meta ProviderMetadata, clientID, code, verifier, redirectURI, nonce string) (AccountSummary, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", clientID)
	form.Set("code_verifier", verifier)
	form.Set("redirect_uri", redirectURI)
	form.Set("resource", c.ResourceURL)

	tok, err := c.postToken(ctx, meta.TokenEndpoint, form)
	if err != nil {
		return AccountSummary{}, err
	}
	jwks, err := c.fetchJWKS(ctx, meta.JWKSURI)
	if err != nil {
		return AccountSummary{}, err
	}
	claims, err := VerifyIDToken(tok.IDToken, jwks, c.Issuer, clientID, nonce, c.now())
	if err != nil {
		return AccountSummary{}, err
	}
	scopes := strings.Fields(tok.Scope)
	expiresAt := c.now().UTC().UnixMilli() + tok.ExpiresIn*1000
	st := AccountState{
		Status:   "connected",
		ClientID: clientID,
		Subject:  claims.Sub,
		Identity: &Identity{Name: claims.Name, Email: claims.Email},
		Scopes:   scopes,
		Credentials: &Credentials{
			AccessToken:       tok.AccessToken,
			RefreshToken:      tok.RefreshToken,
			ExpiresAt:         expiresAt,
			EarliestRefreshAt: tok.EarliestRefreshAt,
		},
	}

	var outID string
	err = config.WithFileLock(indexPath(c.StateDir), func() error {
		idx, err := readIndex(c.StateDir)
		if err != nil {
			return err
		}
		for _, id := range idx.IDs {
			existing, err := readAccountState(c.StateDir, id)
			if err == nil && existing.Subject == claims.Sub {
				outID = id
				break
			}
		}
		if outID == "" {
			if len(idx.IDs) == 0 {
				outID = DefaultSlotID
			} else {
				outID = newAccountID()
			}
			idx.IDs = append(idx.IDs, outID)
		}
		idx.Active = outID
		if err := writeAccountState(c.StateDir, outID, st); err != nil {
			return err
		}
		return writeIndex(c.StateDir, idx)
	})
	if err != nil {
		return AccountSummary{}, err
	}
	return AccountSummary{
		ID:      outID,
		Active:  true,
		Status:  st.Status,
		Sharing: hasScope(st.Scopes, SharingScope),
		Subject: st.Subject,
		Email:   claims.Email,
		Name:    claims.Name,
	}, nil
}

// GetAccessToken returns a valid access token for the active ChatGPT account, refreshing if needed.
func (c *Client) GetAccessToken(ctx context.Context) (string, error) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	var token string
	err := config.WithFileLock(indexPath(c.StateDir), func() error {
		idx, err := readIndex(c.StateDir)
		if err != nil {
			return err
		}
		if idx.Active == "" {
			return errors.New("no active ChatGPT account (run 'agylab chatgpt login')")
		}
		st, err := readAccountState(c.StateDir, idx.Active)
		if err != nil {
			return err
		}
		if st.Status != "connected" || st.Credentials == nil {
			return fmt.Errorf("ChatGPT account %s requires re-authentication", idx.Active)
		}
		nowMs := c.now().UTC().UnixMilli()
		if st.Credentials.AccessToken != "" && st.Credentials.ExpiresAt-RefreshEarlyMarginMs > nowMs && st.PendingRefresh == nil {
			token = st.Credentials.AccessToken
			return nil
		}
		// Refresh token flow
		meta, err := c.DiscoverMetadata(ctx)
		if err != nil {
			return err
		}
		rt := st.Credentials.RefreshToken
		if st.PendingRefresh != nil && st.PendingRefresh.RefreshToken != "" {
			rt = st.PendingRefresh.RefreshToken
		}
		form := url.Values{}
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", rt)
		form.Set("client_id", st.ClientID)
		form.Set("resource", c.ResourceURL)
		res, err := c.postToken(ctx, meta.TokenEndpoint, form)
		if err != nil {
			if strings.Contains(err.Error(), "invalid_grant") {
				st.Status = "reauth_required"
				_ = writeAccountState(c.StateDir, idx.Active, st)
			}
			return err
		}
		nextRefresh := res.RefreshToken
		if nextRefresh == "" {
			nextRefresh = rt
		}
		expiresAt := c.now().UTC().UnixMilli() + res.ExpiresIn*1000
		if res.IDToken != "" {
			st.PendingRefresh = &PendingRefresh{
				RefreshToken: nextRefresh,
				AccessToken:  res.AccessToken,
				ExpiresAt:    expiresAt,
			}
			_ = writeAccountState(c.StateDir, idx.Active, st)
			jwks, jErr := c.fetchJWKS(ctx, meta.JWKSURI)
			if jErr != nil {
				return jErr
			}
			claims, vErr := VerifyIDToken(res.IDToken, jwks, c.Issuer, st.ClientID, "", c.now())
			if vErr != nil {
				return vErr
			}
			if claims.Sub != st.Subject {
				return errors.New("refreshed id_token subject mismatch")
			}
			st.Identity = &Identity{Name: claims.Name, Email: claims.Email}
		}
		st.PendingRefresh = nil
		st.Credentials = &Credentials{
			AccessToken:       res.AccessToken,
			RefreshToken:      nextRefresh,
			ExpiresAt:         expiresAt,
			EarliestRefreshAt: res.EarliestRefreshAt,
		}
		if res.Scope != "" {
			st.Scopes = strings.Fields(res.Scope)
		}
		if err := writeAccountState(c.StateDir, idx.Active, st); err != nil {
			return err
		}
		token = st.Credentials.AccessToken
		return nil
	})
	return token, err
}

// List returns non-secret summaries of all stored ChatGPT subscription accounts.
func (c *Client) List() ([]AccountSummary, error) {
	idx, err := readIndex(c.StateDir)
	if err != nil {
		return nil, err
	}
	out := make([]AccountSummary, 0, len(idx.IDs))
	for _, id := range idx.IDs {
		st, err := readAccountState(c.StateDir, id)
		if err != nil {
			out = append(out, AccountSummary{ID: id, Active: id == idx.Active, Status: "unreadable"})
			continue
		}
		s := AccountSummary{
			ID:      id,
			Active:  id == idx.Active,
			Status:  st.Status,
			Sharing: st.Status == "connected" && st.Credentials != nil && hasScope(st.Scopes, SharingScope),
			Subject: st.Subject,
		}
		if st.Identity != nil {
			s.Email = st.Identity.Email
			s.Name = st.Identity.Name
		}
		out = append(out, s)
	}
	return out, nil
}

// Use switches the active ChatGPT account by ID or email.
func (c *Client) Use(target string) error {
	return config.WithFileLock(indexPath(c.StateDir), func() error {
		idx, err := readIndex(c.StateDir)
		if err != nil {
			return err
		}
		for _, id := range idx.IDs {
			st, err := readAccountState(c.StateDir, id)
			email := ""
			if err == nil && st.Identity != nil {
				email = st.Identity.Email
			}
			if id == target || (email != "" && strings.EqualFold(email, target)) {
				idx.Active = id
				return writeIndex(c.StateDir, idx)
			}
		}
		return fmt.Errorf("ChatGPT account %q not found", target)
	})
}

// Logout clears local credentials first and then revokes the refresh token if supported.
func (c *Client) Logout(ctx context.Context, target string) error {
	var refreshToken, clientID string
	err := config.WithFileLock(indexPath(c.StateDir), func() error {
		idx, err := readIndex(c.StateDir)
		if err != nil {
			return err
		}
		if target == "" {
			target = idx.Active
		}
		if target == "" {
			return errors.New("no active ChatGPT account")
		}
		st, err := readAccountState(c.StateDir, target)
		if err == nil && st.Credentials != nil {
			refreshToken = st.Credentials.RefreshToken
			clientID = st.ClientID
		}
		_ = os.Remove(accountFilePath(c.StateDir, target))
		var nextIDs []string
		for _, id := range idx.IDs {
			if id != target {
				nextIDs = append(nextIDs, id)
			}
		}
		idx.IDs = nextIDs
		if idx.Active == target {
			if len(nextIDs) > 0 {
				idx.Active = nextIDs[0]
			} else {
				idx.Active = ""
			}
		}
		return writeIndex(c.StateDir, idx)
	})
	if err != nil {
		return err
	}
	if refreshToken != "" {
		if meta, err := c.DiscoverMetadata(ctx); err == nil && meta.RevocationEndpoint != "" {
			form := url.Values{}
			form.Set("token", refreshToken)
			form.Set("token_type_hint", "refresh_token")
			if clientID != "" {
				form.Set("client_id", clientID)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.RevocationEndpoint, strings.NewReader(form.Encode()))
			if err == nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				resp, rErr := c.httpClient().Do(req)
				if rErr == nil {
					_ = resp.Body.Close()
				}
			}
		}
	}
	return nil
}

func (c *Client) postToken(ctx context.Context, endpoint string, form url.Values) (tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return tokenResponse{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return tokenResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return tokenResponse{}, fmt.Errorf("token endpoint HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return tokenResponse{}, err
	}
	return tr, nil
}

func (c *Client) fetchJWKS(ctx context.Context, jwksURI string) (JWKSet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return JWKSet{}, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return JWKSet{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return JWKSet{}, fmt.Errorf("JWKS HTTP %d", resp.StatusCode)
	}
	var set JWKSet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return JWKSet{}, err
	}
	return set, nil
}

func randomBase64URL(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hasScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}
