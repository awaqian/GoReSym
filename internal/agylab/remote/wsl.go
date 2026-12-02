// SPDX-License-Identifier: MIT

package remote

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var winDriveRe = regexp.MustCompile(`^([A-Za-z]):[\\/](.*)$`)

// WSLStatus summarizes local WSL environment detection.
type WSLStatus struct {
	InsideWSL  bool     `json:"insideWsl"`
	DistroName string   `json:"distroName,omitempty"`
	HasWSLExe  bool     `json:"hasWslExe"`
	Distros    []string `json:"distros,omitempty"`
}

// DetectWSL checks /proc/version, WSL_DISTRO_NAME, and wsl.exe availability.
func DetectWSL() WSLStatus {
	st := WSLStatus{
		DistroName: strings.TrimSpace(os.Getenv("WSL_DISTRO_NAME")),
	}
	if st.DistroName != "" {
		st.InsideWSL = true
	} else if raw, err := os.ReadFile("/proc/version"); err == nil {
		if strings.Contains(strings.ToLower(string(raw)), "microsoft") {
			st.InsideWSL = true
		}
	}
	if exe, err := exec.LookPath("wsl.exe"); err == nil && exe != "" {
		st.HasWSLExe = true
		if out, err := exec.Command(exe, "-l", "-q").Output(); err == nil {
			cleaned := strings.ReplaceAll(string(out), "\x00", "")
			for _, line := range strings.Split(cleaned, "\n") {
				line = strings.TrimSpace(line)
				if line != "" {
					st.Distros = append(st.Distros, line)
				}
			}
		}
	}
	return st
}

// TranslatePath converts between Windows paths (C:\Users\x -> /mnt/c/Users/x) and WSL paths.
func TranslatePath(p string) string {
	p = strings.TrimSpace(p)
	if m := winDriveRe.FindStringSubmatch(p); len(m) == 3 {
		drive := strings.ToLower(m[1])
		rest := strings.ReplaceAll(m[2], "\\", "/")
		return "/mnt/" + drive + "/" + strings.TrimLeft(rest, "/")
	}
	if strings.HasPrefix(p, "/mnt/") && len(p) >= 7 && p[6] == '/' {
		drive := strings.ToUpper(string(p[5]))
		rest := strings.ReplaceAll(p[7:], "/", "\\")
		return fmt.Sprintf(`%s:\%s`, drive, rest)
	}
	return p
}

// ForwardWSLEnv appends key/u to WSLENV without duplicates.
func ForwardWSLEnv(cur, key string) string {
	entry := key + "/u"
	if cur == "" {
		return entry
	}
	for _, p := range strings.Split(cur, ":") {
		if p == entry || p == key {
			return cur
		}
	}
	return cur + ":" + entry
}

// ProbeLoopback checks whether 127.0.0.1:<port> is reachable within timeout (used for WSL2 mirrored mode checks).
func ProbeLoopback(port int, timeout time.Duration) bool {
	if port <= 0 {
		return false
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// BuildWSLLaunchArgs returns `wsl.exe -d <distro> --cd <dir> -- <cmd...>` args.
func BuildWSLLaunchArgs(distro, workdir string, cmdArgs []string) []string {
	var args []string
	if distro != "" {
		args = append(args, "-d", distro)
	}
	if workdir != "" {
		clean := strings.TrimSpace(workdir)
		if strings.HasPrefix(clean, "/") {
			clean = path.Clean(clean)
		} else {
			clean = filepath.Clean(clean)
		}
		args = append(args, "--cd", clean)
	}
	args = append(args, "--")
	args = append(args, cmdArgs...)
	return args
}
