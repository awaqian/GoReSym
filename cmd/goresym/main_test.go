package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mandiant/GoReSym/internal/dump"
)

func TestCommandErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
	}{
		{nil, 2}, {[]string{"-h"}, 0}, {[]string{"-version"}, 0},
		{[]string{"-strings"}, 2}, {[]string{"-o", "output.json"}, 2},
		{[]string{"nonexistent-binary"}, 1},
	} {
		var stderr bytes.Buffer
		if code := run(tc.args, &stderr); code != tc.code {
			t.Fatalf("%v: exit %d, want %d", tc.args, code, tc.code)
		}
	}
}

func TestJSONPath(t *testing.T) {
	for _, tc := range []struct{ input, output string }{
		{"app.exe", "app.json"}, {"app", "app.json"},
		{"app.debug.exe", "app.debug.json"}, {".app", ".app.json"},
		{".app.exe", ".app.json"}, {"app.json", "app.json"},
		{"目录 with spaces/app.EXE", "目录 with spaces/app.json"},
		{"directory.with.dots/app", "directory.with.dots/app.json"},
		{"../directory/app.bin", "../directory/app.json"},
	} {
		input, output := filepath.FromSlash(tc.input), filepath.FromSlash(tc.output)
		if actual := jsonPath(input); actual != output {
			t.Errorf("jsonPath(%q) = %q, want %q", input, actual, output)
		}
	}
	// Use the host's absolute path syntax, including a drive letter on Windows.
	dir := t.TempDir()
	if actual := jsonPath(filepath.Join(dir, "app.exe")); actual != filepath.Join(dir, "app.json") {
		t.Fatalf("incorrect absolute output path: %q", actual)
	}
}

func TestOutputPreservesInput(t *testing.T) {
	input := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(input, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeOutput(input, &dump.Result{}); err == nil {
		t.Fatal("overwrote input")
	}
	data, err := os.ReadFile(input)
	if err != nil || string(data) != "original" {
		t.Fatal("input changed")
	}
	input = filepath.Join(t.TempDir(), "input.bin")
	if err := os.WriteFile(input, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	output := jsonPath(input)
	for i := 0; i < 2; i++ {
		if err := writeOutput(input, &dump.Result{Version: "1.26"}); err != nil {
			t.Fatal(err)
		}
	}
	data, err = os.ReadFile(output)
	if err != nil || !strings.Contains(string(data), `"Version": "1.26"`) {
		t.Fatalf("output: %s, %v", data, err)
	}
}

func TestCommandWritesBesideInput(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"应用程序.debug.exe", "program"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "directory.with.dots and spaces")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			input := filepath.Join(dir, name)
			source, err := os.Open(executable)
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			target, err := os.Create(input)
			if err != nil {
				t.Fatal(err)
			}
			_, copyErr := io.Copy(target, source)
			closeErr := target.Close()
			if copyErr != nil {
				t.Fatal(copyErr)
			}
			if closeErr != nil {
				t.Fatal(closeErr)
			}
			// Existing output must be replaced successfully on every host OS.
			if err := os.WriteFile(jsonPath(input), []byte("old output"), 0600); err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			if code := run([]string{input}, &stderr); code != 0 {
				t.Fatalf("exit %d: %s", code, &stderr)
			}
			if stderr.Len() != 0 {
				t.Fatalf("successful dump should be silent: %s", &stderr)
			}
			data, err := os.ReadFile(jsonPath(input))
			if err != nil {
				t.Fatal(err)
			}
			var result dump.Result
			if err := json.Unmarshal(data, &result); err != nil {
				t.Fatal(err)
			}
			if result.Version == "" || len(result.UserFunctions) == 0 || len(result.StdFunctions) == 0 {
				t.Fatal("missing symbol metadata")
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 2 {
				t.Fatalf("left temporary output files: %v", entries)
			}
		})
	}
}

func TestFailedDumpPreservesExistingJSON(t *testing.T) {
	input := filepath.Join(t.TempDir(), "invalid.bin")
	if err := os.WriteFile(input, []byte("not a Go executable"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jsonPath(input), []byte("previous JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := run([]string{input}, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	data, err := os.ReadFile(jsonPath(input))
	if err != nil || string(data) != "previous JSON" {
		t.Fatalf("existing JSON changed: %q, %v", data, err)
	}
}
