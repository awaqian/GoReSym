// SPDX-License-Identifier: MIT

package supervisor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSupervisorHealthAndRestartWithHook(t *testing.T) {
	stateDir := t.TempDir()
	hookMarker := filepath.Join(t.TempDir(), "hook-ran.txt")

	sup := New(stateDir, "sh", []string{"-c", "exec sleep 30"}, os.Environ())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- sup.Start(ctx)
	}()

	// Wait for socket & initial PID
	var h1 HealthStatus
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		h1, err = ClientHealth(stateDir)
		if err == nil && h1.Running && h1.PID > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !h1.Running || h1.PID <= 0 {
		t.Fatalf("supervisor did not come up: %+v", h1)
	}

	hookCmd := "echo STOPPED_MUTATION > " + hookMarker
	h2, err := ClientRestart(stateDir, hookCmd)
	if err != nil {
		t.Fatalf("ClientRestart: %v", err)
	}
	if !h2.Running || h2.PID <= 0 || h2.PID == h1.PID || h2.Restarts != 1 {
		t.Fatalf("unexpected post-restart status: h1=%+v h2=%+v", h1, h2)
	}
	raw, err := os.ReadFile(hookMarker)
	if err != nil || string(raw) != "STOPPED_MUTATION\n" {
		t.Fatalf("pre-restart hook missing: %q, err=%v", raw, err)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("supervisor did not shut down cleanly")
	}
}
