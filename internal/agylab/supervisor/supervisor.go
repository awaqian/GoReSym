// SPDX-License-Identifier: MIT

// Package supervisor implements a single-flight process supervisor with SIGTERM->SIGKILL
// escalation, atomic pre-restart hooks, and Unix socket health/restart control for `agy 1.5.22`,
// replicating `ls-restart.cjs` semantics where agy runs its Language Server in-process.
package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

const (
	SocketFileName    = "supervisor.sock"
	KillEscalationMax = 5 * time.Second
)

// HealthStatus describes the current state of the supervised agy process.
type HealthStatus struct {
	Running   bool     `json:"running"`
	PID       int      `json:"pid"`
	Restarts  int      `json:"restarts"`
	StartedAt string   `json:"startedAt,omitempty"`
	Binary    string   `json:"binary"`
	Args      []string `json:"args"`
}

// Supervisor manages a respawnable `agy` child process and a Unix control socket.
type Supervisor struct {
	Binary     string
	Args       []string
	Env        []string
	SocketPath string
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer

	mu         sync.Mutex
	cmd        *exec.Cmd
	waitDone   chan struct{}
	restarting bool
	stopping   bool
	restarts   int
	startedAt  time.Time
	listener   net.Listener
	server     *http.Server
}

// New creates a Supervisor for binary/args with control socket inside stateDir.
func New(stateDir, binary string, args, env []string) *Supervisor {
	return &Supervisor{
		Binary:     binary,
		Args:       append([]string(nil), args...),
		Env:        append([]string(nil), env...),
		SocketPath: filepath.Join(stateDir, SocketFileName),
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
	}
}

// Start launches the child process and control socket, blocking until ctx is cancelled or child exits unexpectedly.
func (s *Supervisor) Start(ctx context.Context) error {
	if err := config.EnsureDir(filepath.Dir(s.SocketPath)); err != nil {
		return err
	}
	_ = os.Remove(s.SocketPath)
	ln, err := net.Listen("unix", s.SocketPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(s.SocketPath, 0o600)
	s.listener = ln
	s.server = &http.Server{Handler: http.HandlerFunc(s.serveControl)}
	go func() {
		_ = s.server.Serve(ln)
	}()
	defer func() {
		_ = s.server.Close()
		_ = os.Remove(s.SocketPath)
	}()

	if err := s.spawnLocked(false); err != nil {
		return err
	}

	for {
		s.mu.Lock()
		done := s.waitDone
		s.mu.Unlock()
		if done == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			s.Stop()
			return nil
		case <-done:
			s.mu.Lock()
			restarting := s.restarting
			stopping := s.stopping
			curDone := s.waitDone
			s.mu.Unlock()
			if stopping {
				return nil
			}
			if restarting {
				if curDone == done {
					select {
					case <-ctx.Done():
						s.Stop()
						return nil
					case <-time.After(25 * time.Millisecond):
					}
				}
				continue
			}
			return nil
		}
	}
}

// Stop cleanly terminates the supervised child process.
func (s *Supervisor) Stop() {
	s.mu.Lock()
	s.stopping = true
	cmd := s.cmd
	done := s.waitDone
	s.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = terminateAndEscalate(cmd, done)
	}
}

// Health returns the current status snapshot.
func (s *Supervisor) Health() HealthStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	pid := 0
	running := false
	if s.cmd != nil && s.cmd.Process != nil && s.waitDone != nil {
		select {
		case <-s.waitDone:
		default:
			pid = s.cmd.Process.Pid
			running = true
		}
	}
	st := HealthStatus{
		Running:  running,
		PID:      pid,
		Restarts: s.restarts,
		Binary:   s.Binary,
		Args:     append([]string(nil), s.Args...),
	}
	if !s.startedAt.IsZero() {
		st.StartedAt = s.startedAt.Format(time.RFC3339)
	}
	return st
}

// RestartWith replicates ls-restart.cjs: single-flight SIGTERM (5s SIGKILL escalation),
// runs action() while the child process is completely stopped, then respawns the child.
func (s *Supervisor) RestartWith(action func() error) error {
	s.mu.Lock()
	if s.restarting {
		s.mu.Unlock()
		return errors.New("restart already in progress")
	}
	s.restarting = true
	cmd := s.cmd
	done := s.waitDone
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.restarting = false
		s.mu.Unlock()
	}()

	if cmd != nil && cmd.Process != nil {
		_ = terminateAndEscalate(cmd, done)
	}
	if action != nil {
		if err := action(); err != nil {
			s.mu.Lock()
			stopping := s.stopping
			s.mu.Unlock()
			if !stopping {
				_ = s.spawnLocked(true)
			}
			return err
		}
	}
	s.mu.Lock()
	stopping := s.stopping
	s.mu.Unlock()
	if stopping {
		return errors.New("supervisor stopping")
	}
	return s.spawnLocked(true)
}

func (s *Supervisor) spawnLocked(isRespawn bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	args := respawnArgs(s.Args, isRespawn)
	cmd := exec.Command(s.Binary, args...)
	cmd.Env = s.Env
	cmd.Stdin = s.Stdin
	cmd.Stdout = s.Stdout
	cmd.Stderr = s.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	s.cmd = cmd
	s.waitDone = done
	s.startedAt = time.Now().UTC()
	if isRespawn {
		s.restarts++
	}
	go func(c *exec.Cmd, ch chan struct{}) {
		_ = c.Wait()
		close(ch)
	}(cmd, done)
	return nil
}

func respawnArgs(base []string, isRespawn bool) []string {
	out := append([]string(nil), base...)
	if !isRespawn {
		return out
	}
	for _, a := range out {
		if a == "acp" || a == "-c" || a == "--continue" || a == "-p" || a == "--print" {
			return out
		}
	}
	return append([]string{"--continue"}, out...)
}

func terminateAndEscalate(cmd *exec.Cmd, done chan struct{}) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-time.After(KillEscalationMax):
		_ = cmd.Process.Kill()
		<-done
		return nil
	}
}

func (s *Supervisor) serveControl(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/health":
		_ = json.NewEncoder(w).Encode(s.Health())
	case r.Method == http.MethodPost && r.URL.Path == "/restart":
		var body struct {
			HookCmd string `json:"hookCmd,omitempty"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body)
		var action func() error
		if strings.TrimSpace(body.HookCmd) != "" {
			hook := body.HookCmd
			action = func() error {
				return exec.Command("sh", "-c", hook).Run()
			}
		}
		if err := s.RestartWith(action); err != nil {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(s.Health())
	default:
		http.NotFound(w, r)
	}
}

func unixClient(socketPath string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

// ClientHealth queries a running Supervisor over its Unix control socket.
func ClientHealth(stateDir string) (HealthStatus, error) {
	sock := filepath.Join(stateDir, SocketFileName)
	resp, err := unixClient(sock).Get("http://unix/health")
	if err != nil {
		return HealthStatus{}, err
	}
	defer resp.Body.Close()
	var st HealthStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return HealthStatus{}, err
	}
	return st, nil
}

// ClientRestart requests a clean RestartWith on the active Supervisor over its Unix socket.
func ClientRestart(stateDir, hookCmd string) (HealthStatus, error) {
	sock := filepath.Join(stateDir, SocketFileName)
	payload, _ := json.Marshal(map[string]string{"hookCmd": hookCmd})
	resp, err := unixClient(sock).Post("http://unix/restart", "application/json", strings.NewReader(string(payload)))
	if err != nil {
		return HealthStatus{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != 200 {
		return HealthStatus{}, fmt.Errorf("restart failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var st HealthStatus
	if err := json.Unmarshal(body, &st); err != nil {
		return HealthStatus{}, err
	}
	return st, nil
}
