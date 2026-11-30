// Package dump extracts compiler metadata and function symbols from Go binaries.
package dump

import (
	"debug/buildinfo"
	"fmt"
	"os"
	"regexp"
	"sort"

	"github.com/mandiant/GoReSym/internal/gosym"
	"github.com/mandiant/GoReSym/internal/goversion"
	"github.com/mandiant/GoReSym/internal/objfile"
)

// Function addresses are virtual addresses; End is exclusive.
type Function struct {
	Start       uint64
	End         uint64
	PackageName string
	FullName    string
}

type Result struct {
	Version        string
	Arch           string
	OS             string
	ImageBase      uint64
	PclntabVersion string
	UserFunctions  []Function
	StdFunctions   []Function
}

var embeddedVersion = regexp.MustCompile(`go1\.[0-9]+(?:\.[0-9]+)?(?:(?:beta|rc)[0-9]+)?`)
var runtimeOS = regexp.MustCompile(`[/\\]runtime[/\\](?:os_|rt0_)([a-z0-9]+)[_.]`)

// File exports all named functions, including runtime and standard library
// functions. versionOverride is only needed when compiler metadata is missing.
func File(path, versionOverride string) (*Result, error) {
	result := &Result{UserFunctions: []Function{}, StdFunctions: []Function{}}
	if versionOverride != "" {
		version, _, ok := goversion.Parse(versionOverride)
		if !ok {
			return nil, fmt.Errorf("invalid Go version %q (expected 1.2 or later)", versionOverride)
		}
		result.Version = version
	}
	f, err := objfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	result.Arch, result.OS = f.GOARCH(), f.FormatOS()
	result.ImageBase, err = f.ImageBase()
	if err != nil {
		return nil, err
	}
	if info, err := buildinfo.ReadFile(path); err == nil {
		if result.Version == "" {
			result.Version, _, _ = goversion.Parse(info.GoVersion)
		}
		for _, setting := range info.Settings {
			switch setting.Key {
			case "GOOS":
				result.OS = setting.Value
			case "GOARCH":
				result.Arch = setting.Value
			}
		}
	}
	var candidates []string
	if result.Version != "" {
		candidates = append(candidates, result.Version)
	}
	if result.Version == "" || result.OS == "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if result.Version == "" {
			candidates = embeddedVersions(data)
			// Last resort: let Functions try every known moduledata layout.
			candidates = append(candidates, "")
		}
		if result.OS == "" {
			if match := runtimeOS.FindSubmatch(data); match != nil {
				result.OS = string(match[1])
			}
		}
	}
	var table *gosym.Table
	var lastErr error
	for _, version := range candidates {
		if table, lastErr = f.Functions(version); lastErr == nil {
			result.Version = version
			break
		}
	}
	if table == nil {
		return nil, lastErr
	}
	result.PclntabVersion = table.Go12line.Version.String()
	for _, fn := range table.Funcs {
		symbol := Function{Start: fn.Entry, End: fn.End, PackageName: fn.PackageName(), FullName: fn.Name}
		if isStandard(symbol.PackageName) {
			result.StdFunctions = append(result.StdFunctions, symbol)
		} else {
			result.UserFunctions = append(result.UserFunctions, symbol)
		}
	}
	return result, nil
}

// embeddedVersions returns the distinct Go versions found in the binary, newest
// first. Buildinfo can be unreadable (for example on PIE ELF builds), and the
// first embedded "go1.x" string is not necessarily the compiler version.
func embeddedVersions(data []byte) []string {
	type candidate struct {
		version string
		minor   int
	}
	seen := make(map[string]bool)
	var found []candidate
	for _, match := range embeddedVersion.FindAll(data, -1) {
		version, minor, ok := goversion.Parse(string(match))
		if !ok || seen[version] {
			continue
		}
		seen[version] = true
		found = append(found, candidate{version, minor})
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].minor > found[j].minor })
	versions := make([]string, len(found))
	for i, c := range found {
		versions[i] = c.version
	}
	return versions
}
