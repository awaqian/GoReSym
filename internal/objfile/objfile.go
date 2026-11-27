// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in internal/LICENSE.
// Copyright (C) 2022 Mandiant, Inc. All Rights Reserved.

// Package objfile locates Go function tables in ELF, PE, and Mach-O executables.
package objfile

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"

	"github.com/mandiant/GoReSym/internal/gosym"
	"github.com/mandiant/GoReSym/internal/goversion"
)

type StompMagicCandidate struct {
	PclntabVa             uint64
	SuspectedModuleDataVa uint64
	LittleEndian          bool
}

type PclntabCandidate struct {
	SecStart                uint64
	PclntabVA               uint64
	StompMagicCandidateMeta *StompMagicCandidate
	Pclntab                 []byte
	Symtab                  []byte
}

type ModuleDataCandidate struct {
	SecStart     uint64
	ModuledataVA uint64
	Moduledata   []byte
}

type rawFile interface {
	pcln_scan(context.Context) (<-chan PclntabCandidate, error)
	moduledata_scan(uint64, bool, bool, []uint64) (*ModuleDataCandidate, error)
	read_memory(uint64, uint64) ([]byte, error)
	goarch() string
	loadAddress() (uint64, error)
}

type File struct {
	r   *os.File
	raw rawFile
}

func Open(name string) (*File, error) {
	r, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	for _, open := range []func(io.ReaderAt) (rawFile, error){openElf, openMacho, openPE} {
		if raw, err := open(r); err == nil {
			return &File{r: r, raw: raw}, nil
		}
	}
	r.Close()
	return nil, fmt.Errorf("%s: unsupported or malformed executable (expected ELF, PE, or Mach-O)", name)
}

func (f *File) Close() error               { return f.r.Close() }
func (f *File) GOARCH() string             { return f.raw.goarch() }
func (f *File) ImageBase() (uint64, error) { return f.raw.loadAddress() }

func (f *File) FormatOS() string {
	switch f.raw.(type) {
	case *peFile:
		return "windows"
	case *machoFile:
		return "darwin"
	default:
		// ELF also covers FreeBSD, Android, and other operating systems.
		return ""
	}
}

// Functions validates candidates against moduledata and reparses the selected
// table with the actual Go text base (which can differ from the section base).
func (f *File) Functions(version string) (*gosym.Table, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	candidates, err := f.raw.pcln_scan(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		cancel()
		// Join the producer before the caller closes the executable.
		for range candidates {
		}
	}()
	_, minor, known := goversion.Parse(version)
	var lastErr error
	for candidate := range candidates {
		tab, err := parseTable(candidate, candidate.SecStart)
		if err != nil {
			lastErr = err
			continue
		}
		layout := tab.Go12line.Version.String()
		if known && goversion.Layout(minor) != layout {
			lastErr = fmt.Errorf("pclntab %s does not match Go %s", layout, version)
			continue
		}
		base, moduleVA, err := f.textBase(candidate, tab, minor)
		if err != nil {
			lastErr = err
			// Go 1.2-1.4 predates moduledata; its function entries are absolute.
			if known && minor < 5 && layout == "1.2" && candidate.StompMagicCandidateMeta == nil {
				return tab, nil
			}
			continue
		}
		if hint := candidate.StompMagicCandidateMeta; hint != nil && hint.SuspectedModuleDataVa != moduleVA {
			continue
		}
		tab, err = parseTable(candidate, base)
		if err == nil {
			return tab, nil
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("no valid Go function table found: %w", lastErr)
	}
	return nil, fmt.Errorf("no valid Go function table found")
}

func parseTable(candidate PclntabCandidate, textBase uint64) (tab *gosym.Table, err error) {
	defer func() {
		if r := recover(); r != nil {
			tab, err = nil, fmt.Errorf("malformed pclntab: %v", r)
		}
	}()
	tab, err = gosym.NewTable(candidate.Symtab, gosym.NewLineTable(candidate.Pclntab, textBase))
	if err != nil {
		return nil, err
	}
	if tab.Go12line == nil || len(tab.Funcs) == 0 {
		return nil, fmt.Errorf("empty Go function table")
	}
	for _, fn := range tab.Funcs {
		if fn.Name == "" || fn.Entry == 0 || fn.End < fn.Entry {
			return nil, fmt.Errorf("invalid Go function %q: %#x..%#x", fn.Name, fn.Entry, fn.End)
		}
	}
	return tab, nil
}

func findAllOccurrences(data []byte, searches [][]byte) []int {
	var results []int
	for _, search := range searches {
		if len(search) == 0 {
			continue
		}
		for offset := 0; offset < len(data); {
			index := bytes.Index(data[offset:], search)
			if index == -1 {
				break
			}
			offset += index
			results = append(results, offset)
			offset++
		}
	}
	return results
}
