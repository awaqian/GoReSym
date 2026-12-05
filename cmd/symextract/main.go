// Command symextract extracts only wanted Go function symbols from a binary
// by locating the pclntab directly (no shotgun scan) and parsing it once
// with GoReSym's own gosym package. Scratch tool for the agy 1.5.25 swarm:
// the full goresym dump OOMs on this VM.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/mandiant/GoReSym/internal/gosym"
)

type Function struct {
	Start       uint64 `json:"Start"`
	End         uint64 `json:"End"`
	PackageName string `json:"PackageName"`
	FullName    string `json:"FullName"`
}

type Result struct {
	Version        string     `json:"Version"`
	Arch           string     `json:"Arch"`
	OS             string     `json:"OS"`
	ImageBase      uint64     `json:"ImageBase"`
	PclntabVersion string     `json:"PclntabVersion"`
	UserFunctions  []Function `json:"UserFunctions"`
	StdFunctions   []Function `json:"StdFunctions"`
}

// findPclntab scans for a plausible pcHeader. Returns file offset, magic version string, nfunc.
func findPclntab(data []byte) (int, string, uint64, error) {
	magics := map[uint32]string{
		0xfffffff0: "1.18", 0xfffffff1: "1.20", 0xfffffff2: "1.21",
		0xfffffff3: "1.22", 0xfffffff4: "1.23", 0xfffffff5: "1.24",
		0xfffffff6: "1.25", 0xfffffff7: "1.26", 0xfffffffb: "1.2", 0xfffffffa: "1.16",
	}
	for magic, ver := range magics {
		pat := make([]byte, 4)
		binary.LittleEndian.PutUint32(pat, magic)
		pat = append(pat, 0, 0) // pad1, pad2 == 0
		for off := 0; ; {
			i := bytes.Index(data[off:], pat)
			if i < 0 {
				break
			}
			off += i
			if off+72 <= len(data) {
				minLC, ptrSize := data[off+6], data[off+7]
				if minLC >= 1 && minLC <= 4 && ptrSize == 8 {
					nfunc := binary.LittleEndian.Uint64(data[off+8:])
					nfiles := binary.LittleEndian.Uint64(data[off+16:])
					funcnameOff := binary.LittleEndian.Uint64(data[off+32:])
					cuOff := binary.LittleEndian.Uint64(data[off+40:])
					filetabOff := binary.LittleEndian.Uint64(data[off+48:])
					pctabOff := binary.LittleEndian.Uint64(data[off+56:])
					pclnOff := binary.LittleEndian.Uint64(data[off+64:])
					if nfunc >= 1000 && nfunc <= 2000000 && nfiles >= 1 && nfiles <= 100000 &&
						funcnameOff > 0 && funcnameOff < cuOff && cuOff < filetabOff && filetabOff < pctabOff && pctabOff < pclnOff && pclnOff < 0x4000000 {
						return off, ver, nfunc, nil
					}
				}
			}
			off++
		}
	}
	return 0, "", 0, fmt.Errorf("no plausible pclntab found")
}

func main() {
	binary := flag.String("binary", "", "path to Go binary")
	namesFile := flag.String("names", "", "file with one FullName per line to extract")
	match := flag.String("match", "", "substring: print all funcs whose FullName contains it")
	out := flag.String("out", "", "output JSON path (with -names)")
	textBase := flag.Uint64("textbase", 0, "text base VA for pclntab PCs (hex ok)")
	flag.Parse()
	if *binary == "" {
		fmt.Fprintln(os.Stderr, "symextract: -binary required")
		os.Exit(2)
	}
	// Read the whole file: pclntab parsing is offset-based and needs the
	// full table (funcdata/pcdata extend far past the header). Holding the
	// 318MB binary is fine; the OOM came from the shotgun scan, not the read.
	data, err := os.ReadFile(*binary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "symextract: read: %v\n", err)
		os.Exit(1)
	}
	off, ver, nfunc, err := findPclntab(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "symextract: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "symextract: pclntab at file off %#x magic go%s nfunc=%d\n", off, ver, nfunc)
	// Slice from pclntab start to end of the read buffer (parsing is offset-based).
	pclntab := data[off:]
	lt := gosym.NewLineTable(pclntab, *textBase)
	table, err := gosym.NewTable(nil, lt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "symextract: NewTable: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "symextract: parsed funcs=%d pclntab=%s\n", len(table.Funcs), table.Go12line.Version.String())

	if *match != "" {
		var hits []string
		for _, fn := range table.Funcs {
			if strings.Contains(fn.Name, *match) {
				hits = append(hits, fmt.Sprintf("%#x-%#x %s", fn.Entry, fn.End, fn.Name))
			}
		}
		sort.Strings(hits)
		for _, h := range hits {
			fmt.Println(h)
		}
		fmt.Fprintf(os.Stderr, "symextract: match %q -> %d funcs\n", *match, len(hits))
		return
	}
	if *namesFile == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "symextract: need -names <file> and -out <path> (or -match)")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*namesFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "symextract: %v\n", err)
		os.Exit(1)
	}
	want := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			want[line] = true
		}
	}
	res := &Result{
		Version:        "",
		Arch:           "amd64",
		OS:             "linux",
		PclntabVersion: table.Go12line.Version.String(),
		UserFunctions:  []Function{},
		StdFunctions:   []Function{},
	}
	missing := map[string]bool{}
	for name := range want {
		missing[name] = true
	}
	for _, fn := range table.Funcs {
		if !want[fn.Name] {
			continue
		}
		delete(missing, fn.Name)
		res.UserFunctions = append(res.UserFunctions, Function{Start: fn.Entry, End: fn.End, PackageName: fn.PackageName(), FullName: fn.Name})
	}
	sort.Slice(res.UserFunctions, func(i, j int) bool { return res.UserFunctions[i].Start < res.UserFunctions[j].Start })
	if len(missing) > 0 {
		var names []string
		for name := range missing {
			names = append(names, name)
		}
		sort.Strings(names)
		fmt.Fprintf(os.Stderr, "symextract: MISSING %d: %v\n", len(names), names)
	}
	enc, err := json.Marshal(res)
	if err != nil {
		fmt.Fprintf(os.Stderr, "symextract: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, enc, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "symextract: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "symextract: wrote %d funcs -> %s\n", len(res.UserFunctions), *out)
}
