// Package dump extracts compiler metadata and function symbols from Go binaries.
package dump

import (
	"debug/buildinfo"
	"fmt"
	"os"
	"regexp"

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
	if result.Version == "" || result.OS == "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if result.Version == "" {
			result.Version, _, _ = goversion.Parse(string(embeddedVersion.Find(data)))
		}
		if result.OS == "" {
			if match := runtimeOS.FindSubmatch(data); match != nil {
				result.OS = string(match[1])
			}
		}
	}
	table, err := f.Functions(result.Version)
	if err != nil {
		return nil, err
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
