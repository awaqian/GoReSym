// SPDX-License-Identifier: MIT

package zh

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestANSIPreservingTranslationAndExternalLocale(t *testing.T) {
	extFile := filepath.Join(t.TempDir(), "locale.json")
	if err := os.WriteFile(extFile, []byte(`[{"source":"Custom Welcome Banner","target":"自定义欢迎横幅"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	dict, err := NewDictionary(extFile)
	if err != nil {
		t.Fatalf("NewDictionary: %v", err)
	}

	var buf bytes.Buffer
	tw := NewTranslateWriter(&buf, dict)
	input := "\x1b[36mAvailable subcommands:\x1b[0m\n  models   List available models\nCustom Welcome Banner\n"
	if _, err := tw.Write([]byte(input)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Flush(); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "\x1b[36m可用子命令：\x1b[0m") || !strings.Contains(out, "列出可用模型") || !strings.Contains(out, "自定义欢迎横幅") {
		t.Fatalf("unexpected translated output: %q", out)
	}
	if !ShouldBypassTranslation([]string{"-p", "hi", "--output-format", "stream-json"}) {
		t.Fatalf("expected bypass for --output-format stream-json")
	}
	if ShouldBypassTranslation([]string{"--help"}) {
		t.Fatalf("did not expect bypass for --help")
	}
}
