// SPDX-License-Identifier: MIT

// Package zh implements a Simplified Chinese UI layer for `agy` and `agylab`,
// supporting embedded CLI translations, external Fanch-hui/antigravity-zh JSON locales,
// ANSI-safe stream translation, and automatic JSON-mode bypass.
package zh

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Dictionary holds ordered longest-first translation pairs.
type Dictionary struct {
	entries  []DictEntry
	replacer *strings.Replacer
}

// NewDictionary creates a Dictionary from built-in MIT CLI phrases plus optional external paths.
func NewDictionary(externalPaths ...string) (*Dictionary, error) {
	bySource := make(map[string]string, len(builtinEntries))
	for _, e := range builtinEntries {
		if e.Source != "" && e.Target != "" {
			bySource[e.Source] = e.Target
		}
	}
	for _, p := range externalPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := loadPathInto(p, bySource); err != nil {
			return nil, err
		}
	}
	entries := make([]DictEntry, 0, len(bySource))
	for src, tgt := range bySource {
		entries = append(entries, DictEntry{Source: src, Target: tgt})
	}
	sort.Slice(entries, func(i, j int) bool {
		if len(entries[i].Source) != len(entries[j].Source) {
			return len(entries[i].Source) > len(entries[j].Source)
		}
		return entries[i].Source < entries[j].Source
	})
	pairs := make([]string, 0, len(entries)*2)
	for _, e := range entries {
		pairs = append(pairs, e.Source, e.Target)
	}
	return &Dictionary{
		entries:  entries,
		replacer: strings.NewReplacer(pairs...),
	}, nil
}

// Translate applies dictionary replacements to text.
func (d *Dictionary) Translate(text string) string {
	if d == nil || d.replacer == nil || text == "" {
		return text
	}
	return d.replacer.Replace(text)
}

// Count returns the number of loaded translation rules.
func (d *Dictionary) Count() int {
	if d == nil {
		return 0
	}
	return len(d.entries)
}

// ShouldBypassTranslation reports whether agy CLI args request structured JSON output.
func ShouldBypassTranslation(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--output-format" && i+1 < len(args) {
			v := strings.ToLower(strings.TrimSpace(args[i+1]))
			if v == "json" || v == "stream-json" {
				return true
			}
		}
		if strings.HasPrefix(a, "--output-format=") {
			v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--output-format=")))
			if v == "json" || v == "stream-json" {
				return true
			}
		}
	}
	return false
}

func loadPathInto(p string, out map[string]string) error {
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	if info.IsDir() {
		ents, err := os.ReadDir(p)
		if err != nil {
			return err
		}
		for _, ent := range ents {
			if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".json") {
				if err := loadJSONFileInto(filepath.Join(p, ent.Name()), out); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return loadJSONFileInto(p, out)
}

func loadJSONFileInto(file string, out map[string]string) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var arr []DictEntry
	if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
		for _, e := range arr {
			if e.Source != "" && e.Target != "" && len(e.Source) >= 4 {
				out[e.Source] = e.Target
			}
		}
		return nil
	}
	var obj map[string]string
	if err := json.Unmarshal(raw, &obj); err != nil {
		return err
	}
	for k, v := range obj {
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return nil
}
