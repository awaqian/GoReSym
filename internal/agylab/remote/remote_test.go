// SPDX-License-Identifier: MIT

package remote

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSHConfigAndForwardStore(t *testing.T) {
	t.Setenv("AGY_LAB_NO_KEYRING", "1")
	dump := `
hostname DevBox.Example.com
user alice
port 2222
proxyjump none
proxycommand none
addressfamily inet
`
	cfg, err := ParseSSHConfig(dump)
	if err != nil {
		t.Fatalf("ParseSSHConfig: %v", err)
	}
	if cfg.HostName != "devbox.example.com" || cfg.User != "alice" || cfg.Port != 2222 {
		t.Fatalf("unexpected SSHConfig: %+v", cfg)
	}
	if _, err := ParseSSHConfig("hostname x\nuser a\nport 22\nproxyjump %h\n"); err == nil {
		t.Fatalf("expected percent-token ProxyJump rejection")
	}

	stateDir := t.TempDir()
	rec1, err := GetOrCreateForward(stateDir, cfg.RouteKey())
	if err != nil || rec1.Port < PortMin || rec1.Port >= PortMin+PortSpan || len(rec1.Token) != 64 {
		t.Fatalf("GetOrCreateForward = %+v, err=%v", rec1, err)
	}
	rec2, err := GetOrCreateForward(stateDir, cfg.RouteKey())
	if err != nil || rec2.Port != rec1.Port || rec2.Token != rec1.Token {
		t.Fatalf("expected persisted forward record, got %+v vs %+v", rec2, rec1)
	}
	disk, _ := os.ReadFile(filepath.Join(stateDir, ForwardsFileName))
	if strings.Contains(string(disk), rec1.Token) {
		t.Fatalf("plaintext forward token leaked on disk")
	}
}

func TestProxyGateAuthAndProbe(t *testing.T) {
	reachedUpstream := false
	cloud := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reachedUpstream = true
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Fatalf("Proxy-Authorization header should be stripped")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"forwarded":true}`))
	})

	gate, err := StartProxyGate("secret-gate-tok", "marker-1", cloud)
	if err != nil {
		t.Fatalf("StartProxyGate: %v", err)
	}
	defer gate.Close()

	base := "http://127.0.0.1:" + itoa(gate.Port)
	// 1. One-time probe succeeds first time (204) and fails second time (403)
	resp1, err := http.Get(base + gate.CheckPath)
	if err != nil || resp1.StatusCode != 204 {
		t.Fatalf("probe 1 = %v err=%v", resp1, err)
	}
	_ = resp1.Body.Close()
	resp2, _ := http.Get(base + gate.CheckPath)
	if resp2.StatusCode != 403 {
		t.Fatalf("probe 2 should fail with 403, got %d", resp2.StatusCode)
	}
	_ = resp2.Body.Close()

	// 2. Unauthenticated forward -> 403
	respUnauth, _ := http.Get(base + "/v1internal:listExperiments")
	if respUnauth.StatusCode != 403 {
		t.Fatalf("expected 403 unauth, got %d", respUnauth.StatusCode)
	}
	_ = respUnauth.Body.Close()

	// 3. Authenticated proxy-form forward -> 200
	proxyURL, _ := url.Parse(base)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	req, _ := http.NewRequest(http.MethodPost, "http://agy-lab-cloud.invalid/v1internal:listExperiments", nil)
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("lab:secret-gate-tok")))
	respAuth, err := client.Do(req)
	if err != nil || respAuth.StatusCode != 200 || !reachedUpstream {
		t.Fatalf("authenticated proxy forward failed: resp=%v reached=%v err=%v", respAuth, reachedUpstream, err)
	}
	_ = respAuth.Body.Close()
	_ = httptest.NewServer(nil)
}

func TestWSLHelpers(t *testing.T) {
	if got := TranslatePath(`C:\Users\dev\repo`); got != `/mnt/c/Users/dev/repo` {
		t.Fatalf("win->wsl = %q", got)
	}
	if got := TranslatePath(`/mnt/d/work/proj`); got != `D:\work\proj` {
		t.Fatalf("wsl->win = %q", got)
	}
	if got := ForwardWSLEnv("FOO/p", "ANTIGRAVITY_AUTH_SUCCESS_APP"); got != "FOO/p:ANTIGRAVITY_AUTH_SUCCESS_APP/u" {
		t.Fatalf("ForwardWSLEnv = %q", got)
	}
	script := BootstrapEnvScript(23456, "tok'$(id)", "m-1", `/tmp/ws"; id; echo $(uname)`)
	if strings.Contains(script, `echo "AGY_LAB_SSH_READY`) {
		t.Fatalf("BootstrapEnvScript still uses unsafe double-quoted echo: %s", script)
	}
	if !strings.Contains(script, `agy_lab_ws='/tmp/ws"; id; echo $(uname)'`) {
		t.Fatalf("BootstrapEnvScript did not POSIX single-quote workspace: %s", script)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
