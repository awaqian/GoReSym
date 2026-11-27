// Command goresym writes Go compiler versions and function symbols to a JSON
// file beside the input executable.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mandiant/GoReSym/internal/dump"
)

var version = "dev"

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("goresym", flag.ContinueOnError)
	flags.SetOutput(stderr)
	override := flags.String("v", "", "Override the input Go version, e.g. 1.20.5")
	showVersion := flags.Bool("version", false, "Print the goresym tool version")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: goresym [options] <binary>")
		fmt.Fprintln(stderr, "Dump all Go runtime, standard-library, and application function symbols.")
		fmt.Fprintln(stderr, "Write <binary-name>.json beside the input, replacing its final extension.")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stderr, version)
		return 0
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return 2
	}
	result, err := dump.File(flags.Arg(0), *override)
	if err == nil {
		err = writeOutput(flags.Arg(0), result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "goresym: %v\n", err)
		return 1
	}
	return 0
}

func jsonPath(input string) string {
	name := filepath.Base(input)
	// A leading dot alone denotes a hidden filename, not an extension.
	if ext := filepath.Ext(name); ext != name {
		name = strings.TrimSuffix(name, ext)
	}
	return filepath.Join(filepath.Dir(input), name+".json")
}

// Write to a sibling temporary file so failed extraction or writes cannot leave
// a partial JSON document. Never overwrite the input, including hard links.
func writeOutput(input string, result *dump.Result) error {
	path := jsonPath(input)
	source, err := os.Stat(input)
	if err != nil {
		return err
	}
	if target, err := os.Stat(path); err == nil && os.SameFile(source, target) {
		return fmt.Errorf("output must not overwrite the input binary")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".goresym-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	writeErr := encoder.Encode(result)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
