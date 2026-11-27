package dump

import "strings"

// Roots cover current and historical Go standard packages. Unknown package
// roots remain application code; external module paths are never standard.
var standardRoots = map[string]bool{
	"archive":     true,
	"arena":       true,
	"bufio":       true,
	"builtin":     true,
	"bytes":       true,
	"cmp":         true,
	"cmd":         true,
	"compress":    true,
	"constraints": true,
	"container":   true,
	"context":     true,
	"crypto":      true,
	"database":    true,
	"debug":       true,
	"embed":       true,
	"encoding":    true,
	"errors":      true,
	"expvar":      true,
	"flag":        true,
	"fmt":         true,
	"go":          true,
	"hash":        true,
	"html":        true,
	"image":       true,
	"index":       true,
	"internal":    true,
	"io":          true,
	"iter":        true,
	"lib9":        true,
	"libbio":      true,
	"liblink":     true,
	"libmach":     true,
	"log":         true,
	"maps":        true,
	"math":        true,
	"mime":        true,
	"net":         true,
	"os":          true,
	"path":        true,
	"plugin":      true,
	"reflect":     true,
	"regexp":      true,
	"runtime":     true,
	"slices":      true,
	"sort":        true,
	"strconv":     true,
	"strings":     true,
	"structs":     true,
	"sync":        true,
	"syscall":     true,
	"testdata":    true,
	"testing":     true,
	"text":        true,
	"time":        true,
	"unicode":     true,
	"unique":      true,
	"unsafe":      true,
	"vendor":      true,
	"weak":        true,
}

func isStandard(pkg string) bool {
	if pkg == "" || pkg == "type" || pkg == "go" {
		return true
	}
	if strings.HasPrefix(pkg, "vendor/") {
		return true
	}
	root, _, _ := strings.Cut(pkg, "/")
	return standardRoots[root]
}
