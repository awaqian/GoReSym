// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"path/filepath"
	"syscall"
)

// WithFileLock executes fn while holding an exclusive advisory flock on lockTarget + ".lock".
func WithFileLock(lockTarget string, fn func() error) error {
	lockPath := lockTarget + ".lock"
	if err := EnsureDir(filepath.Dir(lockPath)); err != nil {
		return err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}()
	return fn()
}
