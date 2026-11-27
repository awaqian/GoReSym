// Package goversion handles compiler versions and their pclntab layouts.
package goversion

import (
	"regexp"
	"strconv"
)

var versionPattern = regexp.MustCompile(`^(?:devel )?(?:go)?(1\.([0-9]+)(?:\.[0-9]+)?(?:(?:beta|rc)[0-9]+)?)(?:$|[- ])`)

// Parse accepts release, prerelease, and development compiler versions.
func Parse(value string) (version string, minor int, ok bool) {
	m := versionPattern.FindStringSubmatch(value)
	if m == nil {
		return "", 0, false
	}
	minor, err := strconv.Atoi(m[2])
	return m[1], minor, err == nil && minor >= 2
}

// Layout returns the metadata layout, which can predate the compiler version.
func Layout(minor int) string {
	switch {
	case minor >= 20:
		return "1.20"
	case minor >= 18:
		return "1.18"
	case minor >= 16:
		return "1.16"
	default:
		return "1.2"
	}
}
