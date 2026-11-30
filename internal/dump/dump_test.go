package dump

import (
	"bytes"
	"debug/buildinfo"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func fixtureCommand(args ...string) *exec.Cmd {
	cmd := exec.Command("go", args...)
	cmd.Env = os.Environ()
	// The parser can be compiled by an older Go while the input is produced by
	// a new release. Normal tests use the already-selected local toolchain.
	if toolchain := os.Getenv("GORESYM_TEST_TOOLCHAIN"); toolchain != "" {
		cmd.Env = append(cmd.Env, "GOTOOLCHAIN="+toolchain)
	}
	return cmd
}

func buildFixture(t *testing.T, target string, stripped bool) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "hello.bin")
	args := []string{"build", "-o", name}
	if stripped {
		args = append(args, "-ldflags=-s -w")
	}
	args = append(args, "../../testdata/hello")
	parts := strings.Split(target, "/")
	cmd := fixtureCommand(args...)
	cmd.Env = append(cmd.Env, "GOOS="+parts[0], "GOARCH="+parts[1], "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, output)
	}
	return name
}

func TestExecutableFormats(t *testing.T) {
	for _, target := range []string{"windows/amd64", "windows/386", "windows/arm64", "linux/amd64", "linux/386", "linux/arm64", "darwin/amd64", "darwin/arm64", "linux/ppc64", "linux/riscv64", "linux/loong64"} {
		t.Run(target, func(t *testing.T) {
			for _, stripped := range []bool{false, true} {
				t.Run(fmt.Sprintf("stripped=%v", stripped), func(t *testing.T) {
					name := buildFixture(t, target, stripped)
					result, err := File(name, "")
					if err != nil {
						t.Fatal(err)
					}
					parts := strings.Split(target, "/")
					info, err := buildinfo.ReadFile(name)
					if err != nil {
						t.Fatal(err)
					}
					if result.Version != strings.TrimPrefix(info.GoVersion, "go") || result.OS != parts[0] || result.Arch != parts[1] || result.PclntabVersion != "1.20" {
						t.Fatalf("incorrect compiler metadata: %s/%s Go %s, pclntab %s", result.OS, result.Arch, result.Version, result.PclntabVersion)
					}
					for _, name := range []string{"main.main", "main.greeting", "main.identity[go.shape.int]", "main.(*box[go.shape.string]).get"} {
						fn := functionNamed(result.UserFunctions, name)
						if fn == nil || fn.Start < result.ImageBase || fn.End <= fn.Start {
							t.Fatalf("missing or invalid function %s: %+v", name, fn)
						}
					}
					if functionNamed(result.StdFunctions, "runtime.main") == nil {
						t.Fatal("missing runtime.main")
					}
					if !stripped {
						checkNativeSymbols(t, name, result)
					} else {
						checkWithoutVersion(t, name, result)
					}
				})
			}
		})
	}
}

func TestEmbeddedVersions(t *testing.T) {
	data := []byte("prefix go1.26 middle go1.28 again go1.28 patch go1.9 suffix")
	got := embeddedVersions(data)
	want := []string{"1.28", "1.26", "1.9"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("embeddedVersions = %v, want %v", got, want)
	}
}

func checkNativeSymbols(t *testing.T, path string, result *Result) {
	t.Helper()
	output, err := fixtureCommand("tool", "nm", path).CombinedOutput()
	if err != nil {
		t.Fatalf("go tool nm: %v\n%s", err, output)
	}
	// Native symbols include .abi0, while pclntab intentionally uses the same
	// Go name for a function and its ABI wrapper. Compare both valid addresses.
	native := make(map[string]map[uint64]bool)
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && (fields[1] == "T" || fields[1] == "t") {
			address, err := strconv.ParseUint(fields[0], 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			name := strings.TrimSuffix(strings.Join(fields[2:], " "), ".abi0")
			if native[name] == nil {
				native[name] = make(map[uint64]bool)
			}
			native[name][address] = true
		}
	}
	checked := 0
	for _, fn := range append(append([]Function{}, result.UserFunctions...), result.StdFunctions...) {
		if addresses, ok := native[fn.FullName]; ok {
			if !addresses[fn.Start] {
				t.Errorf("%s: recovered %#x is absent from native addresses %v", fn.FullName, fn.Start, addresses)
			}
			checked++
		}
	}
	if checked < 100 {
		t.Fatalf("only compared %d native function addresses", checked)
	}
}

func checkWithoutVersion(t *testing.T, path string, expected *Result) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Destroy buildinfo and every compiler-version string without changing any
	// offsets, pclntab, or moduledata. This also tests format-based arch detection.
	magic := []byte("\xff Go buildinf:")
	if !bytes.Contains(data, magic) {
		t.Fatal("buildinfo header not found")
	}
	data = bytes.ReplaceAll(data, magic, bytes.Repeat([]byte{'_'}, len(magic)))
	for _, location := range embeddedVersion.FindAllIndex(data, -1) {
		for i := location[0]; i < location[1]; i++ {
			data[i] = '_'
		}
	}
	masked := filepath.Join(t.TempDir(), "no-version.bin")
	if err := os.WriteFile(masked, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, override := range []string{"", expected.Version, "go" + expected.Version} {
		actual, err := File(masked, override)
		if err != nil {
			t.Fatalf("version override %q: %v", override, err)
		}
		wantVersion := ""
		if override != "" {
			wantVersion = expected.Version
		}
		if actual.Version != wantVersion || actual.Arch != expected.Arch || actual.ImageBase != expected.ImageBase || actual.PclntabVersion != expected.PclntabVersion {
			t.Fatalf("version override %q: incorrect metadata: Go %s %s, base %#x, pclntab %s", override, actual.Version, actual.Arch, actual.ImageBase, actual.PclntabVersion)
		}
		if !reflect.DeepEqual(actual.UserFunctions, expected.UserFunctions) || !reflect.DeepEqual(actual.StdFunctions, expected.StdFunctions) {
			t.Fatalf("version override %q changed recovered function names or addresses", override)
		}
	}
}

func functionNamed(functions []Function, name string) *Function {
	for i := range functions {
		if functions[i].FullName == name {
			return &functions[i]
		}
	}
	return nil
}

// Historical/packed samples are optional external test data, not build inputs.
func TestRegressionCorpus(t *testing.T) {
	corpus := os.Getenv("GORESYM_CORPUS")
	if corpus == "" {
		t.Skip("set GORESYM_CORPUS to the extracted upstream weirdbins directory")
	}
	cases := map[string]uint64{
		"bigendian":                      0x150c30,
		"elf_data_rel_ro_pclntab":        0x17c080,
		"fmtisfun_lin":                   0x47c070,
		"fmtisfun_lin_stripped":          0x47c070,
		"fmtisfun_macho":                 0x10879b0,
		"fmtisfun_win":                   0x489310,
		"fmtisfun_win_stripped":          0x489310,
		"hello":                          0x499080,
		"hello_lin":                      0x499080,
		"hello_stripped_lin":             0x499080,
		"windows_rdata_pclntab":          0x4a57a0,
		"windows_stripped_rdata_pclntab": 0x4a57a0,
		"GoReSym_garbled":                0x55b800,
		"kubectl_macho":                  0x5cd9e40,
		"notgo_invalid_bss_secsize":      0,
		"zero_elf_palignment":            0,
	}
	for name, address := range cases {
		t.Run(name, func(t *testing.T) {
			result, err := File(filepath.Join(corpus, name), "")
			if address == 0 {
				if err == nil {
					t.Fatal("accepted a non-Go binary")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			main := functionNamed(result.UserFunctions, "main.main")
			if main == nil || main.Start != address {
				t.Fatalf("main.main = %+v, want %#x", main, address)
			}
		})
	}
}

func TestInvalidInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid")
	if err := os.WriteFile(path, []byte("not an executable"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := File(path, ""); err == nil {
		t.Fatal("accepted invalid input")
	}
	if _, err := File(path+"-missing", ""); err == nil {
		t.Fatal("accepted missing input")
	}
	if _, err := File(path, "1.invalid"); err == nil {
		t.Fatal("accepted invalid version")
	}
}
