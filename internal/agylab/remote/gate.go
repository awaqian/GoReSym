// SPDX-License-Identifier: MIT

package remote

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ProxyGate is the authenticated local HTTP proxy gate forwarded over `ssh -R`.
// It only accepts:
//  1. One-time liveness check GET /agy-lab-ssh-check/<uuid>
//  2. Proxy-form requests carrying Basic lab:<token> auth, forwarded to CloudProxy.
type ProxyGate struct {
	Port       int
	Token      string
	TokenHash  [32]byte
	CheckPath  string
	CheckSeen  bool
	CloudProxy http.Handler

	mu       sync.Mutex
	expires  time.Time
	listener net.Listener
	server   *http.Server
}

// StartProxyGate binds 127.0.0.1:0 and wraps handler behind token + liveness gate.
func StartProxyGate(token, marker string, cloudHandler http.Handler) (*ProxyGate, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	pg := &ProxyGate{
		Port:       port,
		Token:      token,
		TokenHash:  sha256.Sum256([]byte(token)),
		CheckPath:  "/agy-lab-ssh-check/" + marker,
		CloudProxy: cloudHandler,
		expires:    time.Now().Add(10 * time.Minute),
		listener:   ln,
	}
	pg.server = &http.Server{Handler: http.HandlerFunc(pg.serveHTTP)}
	go func() {
		_ = pg.server.Serve(ln)
	}()
	return pg, nil
}

// Close stops the proxy gate listener.
func (g *ProxyGate) Close() error {
	if g.server != nil {
		return g.server.Close()
	}
	return nil
}

func (g *ProxyGate) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == g.CheckPath {
		g.mu.Lock()
		valid := !g.CheckSeen && time.Now().Before(g.expires)
		if valid {
			g.CheckSeen = true
		}
		g.mu.Unlock()
		if !valid {
			http.Error(w, "Probe expired or consumed", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if !g.authorize(r.Header.Get("Proxy-Authorization")) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":403,"message":"SSH proxy gate authentication failed"}}`))
		return
	}

	r.Header.Del("Proxy-Authorization")
	if g.CloudProxy == nil {
		http.Error(w, "upstream proxy unavailable", http.StatusBadGateway)
		return
	}
	// Convert proxy-form URL (http://agy-lab-cloud.invalid/v1internal:...) to origin-form path.
	if r.URL.IsAbs() {
		r.URL.Scheme = ""
		r.URL.Host = ""
		if r.URL.Path == "" {
			r.URL.Path = "/"
		}
		r.RequestURI = r.URL.RequestURI()
	}
	g.CloudProxy.ServeHTTP(w, r)
}

func (g *ProxyGate) authorize(header string) bool {
	if !strings.HasPrefix(header, "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(header, "Basic ")))
	if err != nil {
		return false
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 || parts[0] != "lab" {
		return false
	}
	gotHash := sha256.Sum256([]byte(parts[1]))
	return subtle.ConstantTimeCompare(gotHash[:], g.TokenHash[:]) == 1
}

// posixSingleQuote returns a POSIX-shell single-quoted literal with NUL bytes stripped.
func posixSingleQuote(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// BootstrapEnvScript builds the stdin-only remote environment & shared config symlink bootstrap.
func BootstrapEnvScript(remotePort int, token, marker, workspace string) string {
	return fmt.Sprintf(`set -e
agy_lab_port=%d
agy_lab_tok=%s
agy_lab_marker=%s
agy_lab_ws=%s
export HTTP_PROXY="http://lab:${agy_lab_tok}@127.0.0.1:${agy_lab_port}"
export http_proxy="$HTTP_PROXY"
export NO_PROXY="127.0.0.1,localhost"
mkdir -p "$HOME/.agy-lab/gemini/config"
for item in GEMINI.md skills config/skills; do
  if [ -e "$HOME/.gemini/$item" ] && [ ! -e "$HOME/.agy-lab/gemini/$item" ]; then
    ln -sfn "$HOME/.gemini/$item" "$HOME/.agy-lab/gemini/$item"
  fi
done
printf 'AGY_LAB_SSH_READY port=%%s marker=%%s workspace=%%s\n' "$agy_lab_port" "$agy_lab_marker" "$agy_lab_ws"
`, remotePort, posixSingleQuote(token), posixSingleQuote(marker), posixSingleQuote(workspace))
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	// Fallback deterministic if rand fails, otherwise crypto/rand via helper
	_, _ = randRead(b)
	return hex.EncodeToString(b)
}
