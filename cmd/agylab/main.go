// SPDX-License-Identifier: MIT

// Command agylab provides Go-rebuilt CLI companion capabilities for patched Antigravity CLI (`agy`).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mandiant/GoReSym/internal/agylab/accounts"
	"github.com/mandiant/GoReSym/internal/agylab/config"
	"github.com/mandiant/GoReSym/internal/agylab/contextspeed"
	agerrors "github.com/mandiant/GoReSym/internal/agylab/errors"
	"github.com/mandiant/GoReSym/internal/agylab/inventory"
	"github.com/mandiant/GoReSym/internal/agylab/proxy"
	"github.com/mandiant/GoReSym/internal/agylab/remote"
	"github.com/mandiant/GoReSym/internal/agylab/siwc"
	"github.com/mandiant/GoReSym/internal/agylab/stability"
	"github.com/mandiant/GoReSym/internal/agylab/supervisor"
	agysync "github.com/mandiant/GoReSym/internal/agylab/sync"
	"github.com/mandiant/GoReSym/internal/agylab/wire"
	"github.com/mandiant/GoReSym/internal/agylab/zh"
)

type exitCodeError struct {
	code int
}

func (e exitCodeError) Error() string {
	return fmt.Sprintf("exit status %d", e.code)
}

func posixSingleQuote(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		var ec exitCodeError
		if errors.As(err, &ec) {
			os.Exit(ec.code)
		}
		fmt.Fprintf(os.Stderr, "agylab: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage()
		return nil
	}
	switch args[0] {
	case "help", "-h", "--help":
		printUsage()
		return nil
	case "statusline":
		return runStatusLine(args[1:])
	case "monitor":
		return runMonitor(args[1:])
	case "errors":
		return runErrors(args[1:])
	case "init":
		return runInit()
	case "mode":
		return runMode(args[1:])
	case "models":
		return runModels(args[1:])
	case "discover":
		return runDiscover(args[1:])
	case "requests":
		return runRequests(args[1:])
	case "stability":
		return runStability(args[1:])
	case "serve":
		return runServe(args[1:])
	case "chatgpt":
		return runChatGPT(args[1:])
	case "accounts":
		return runAccounts(args[1:])
	case "sync":
		return runSync(args[1:])
	case "ssh":
		return runSSH(args[1:])
	case "wsl":
		return runWSL(args[1:])
	case "supervisor":
		return runSupervisor(args[1:])
	case "health":
		return runHealth()
	case "restart":
		return runRestart(args[1:])
	case "lang":
		return runLang(args[1:])
	default:
		return runLaunch(args)
	}
}

func printUsage() {
	fmt.Print(`agylab — Go companion for Antigravity CLI (agy 1.5.22)

Subcommands:
  init
  mode       [google|local]
  models
  discover   <connection-id> [--add]
  statusline [--install] [--profile DIR] [--no-color] [--lang en|zh] [--cycle-limit]
  monitor    [--once|--watch] [--conversation ID] [--profile DIR] [--lang en|zh]
  errors     [--list|--view|--export FILE] [--conversation ID|--all] [--filter STR] [--code N] [--days N] [--profile DIR]
  requests   [runId|--all|--list] [--output FILE]
  stability  [inspect|reset]
  chatgpt    [login [--print-url]|list|use ID|logout|status]
  accounts   [list|status|save|switch EMAIL|import FILE|export FILE|remove EMAIL|refresh EMAIL]
  sync       [status|shared|separate|merge] [--dry-run] [--backup-dir DIR]
  ssh        <host> [--workspace DIR] [--upstream URL] [--dry-run]
  wsl        [status|list|path PATH|open DISTRO]
  supervisor [--binary PATH] [--] [agy args...]
  health
  restart    [--hook CMD]
  lang       [zh|en] [--dict PATH]
  serve      [--mode local|google] [--upstream URL]
  [--model ID] [--binary PATH] [--lang zh|en] [--zh-dict PATH] [--] [agy args...]
`)
}

func runInit() error {
	file, err := config.InitConnections(config.StateDir())
	if err != nil {
		return err
	}
	fmt.Println(file)
	return nil
}

func runMode(args []string) error {
	stateDir := config.StateDir()
	if len(args) == 0 {
		m, err := config.ReadMode(stateDir)
		if err != nil {
			return err
		}
		fmt.Printf("Current mode: %s\n", m)
		return nil
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: agylab mode [google|local]")
	}
	if err := config.WriteMode(stateDir, args[0]); err != nil {
		return err
	}
	fmt.Printf("Mode switched to %s.\n", args[0])
	return nil
}

func runModels(args []string) error {
	conns, err := config.LoadConnections(config.StateDir())
	if err != nil {
		return err
	}
	for _, c := range conns {
		for _, v := range proxy.VariantsFor(c) {
			fmt.Printf("%s\t%s\n", v.ID, v.Label)
		}
	}
	return nil
}

func runDiscover(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	add := fs.Bool("add", false, "append discovered models to connections.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: agylab discover <connection-id> [--add]")
	}
	id := fs.Arg(0)
	stateDir := config.StateDir()
	conns, err := config.LoadConnections(stateDir)
	if err != nil {
		return err
	}
	var target *config.Connection
	for i := range conns {
		if conns[i].ID == id {
			target = &conns[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("connection %q not found", id)
	}
	prov := makeTokenProvider(stateDir, conns)
	key, err := prov.GetAPIKey(context.Background(), *target)
	if err != nil {
		return err
	}
	models, err := wire.DiscoverModels(context.Background(), nil, target.BaseURL, key, target.Auth == "chatgpt")
	if err != nil {
		return err
	}
	for _, m := range models {
		fmt.Printf("%s\tctx=%d\tefforts=%s\n", m.ID, m.ContextTokens, strings.Join(m.Efforts, ","))
	}
	if *add && len(models) > 0 {
		existing := map[string]bool{}
		for _, c := range conns {
			existing[c.ID] = true
		}
		added := 0
		for i, m := range models {
			newID := fmt.Sprintf("%s%d", id, i+1)
			if len(newID) > 12 {
				newID = newID[:12]
			}
			if existing[newID] {
				continue
			}
			existing[newID] = true
			conns = append(conns, config.Connection{
				ID:               newID,
				Model:            m.ID,
				Label:            m.Label,
				Auth:             target.Auth,
				BaseURL:          target.BaseURL,
				APIKeyEnv:        target.APIKeyEnv,
				WireAPI:          target.WireAPI,
				ContextTokens:    m.ContextTokens,
				ReasoningEfforts: m.Efforts,
			})
			added++
		}
		if added > 0 {
			if err := config.SaveConnections(stateDir, conns); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "Added %d connection(s) to connections.json\n", added)
		}
	}
	return nil
}

func runRequests(args []string) error {
	fs := flag.NewFlagSet("requests", flag.ContinueOnError)
	list := fs.Bool("list", false, "list recorded request inventory runs")
	all := fs.Bool("all", false, "export all runs")
	output := fs.String("output", "", "write JSON export to file (0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	stateDir := config.StateDir()
	if *list {
		runs, err := inventory.ListRuns(stateDir)
		if err != nil {
			return err
		}
		for _, r := range runs {
			status := "active"
			if r.Completed {
				status = "completed"
			}
			fmt.Printf("%s\t%s\t%s\t%s\n", r.ID, r.Mode, status, r.UpdatedAt)
		}
		return nil
	}
	var runID string
	if fs.NArg() > 0 {
		runID = fs.Arg(0)
	}
	out, err := inventory.ExportRuns(stateDir, runID, *all)
	if err != nil {
		return err
	}
	out = append(out, '\n')
	if *output != "" {
		if err := agerrors.WriteExclusiveReport(*output, string(out)); err != nil {
			return err
		}
		fmt.Printf("Exported request inventory to %s\n", *output)
		return nil
	}
	fmt.Print(string(out))
	return nil
}

func runStability(args []string) error {
	catPath := filepath.Join(config.StateDir(), stability.CatalogFileName)
	ps := stability.NewPromptStability(catPath)
	sub := "inspect"
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "inspect":
		cat, err := ps.LoadCatalog()
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(cat, "", "  ")
		fmt.Println(string(b))
		return nil
	case "reset":
		if err := ps.Reset(); err != nil {
			return err
		}
		fmt.Println("Cleared prompt stability catalog.")
		return nil
	default:
		return fmt.Errorf("usage: agylab stability [inspect|reset]")
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	mode := fs.String("mode", "", "local or google (defaults to mode.json)")
	upstream := fs.String("upstream", proxy.DefaultCloudCodeUpstream, "upstream Cloud Code origin for google mode")
	if err := fs.Parse(args); err != nil {
		return err
	}
	stateDir := config.StateDir()
	if *mode == "" {
		m, err := config.ReadMode(stateDir)
		if err != nil {
			return err
		}
		*mode = m
	}
	conns, err := config.LoadConnections(stateDir)
	if err != nil {
		return err
	}
	prov := makeTokenProvider(stateDir, conns)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	if *mode == "google" {
		cp, err := proxy.StartCloudProxy(stateDir, *upstream, prov)
		if err != nil {
			return err
		}
		defer cp.Close()
		fmt.Printf("CLOUD_CODE_URL=%s\n", cp.URL)
		<-sigCh
		return nil
	}
	rt, err := proxy.StartLocalRuntime(stateDir, prov)
	if err != nil {
		return err
	}
	defer rt.Close()
	fmt.Printf("GOOGLE_GEMINI_BASE_URL=%s\nGEMINI_API_KEY=%s\n", rt.URL, rt.AccessKey)
	<-sigCh
	return nil
}

func runLaunch(args []string) error {
	var requestedModel, binaryPath, upstreamOverride string
	langFlag := ""
	zhDictFlag := ""
	var forwarded []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			forwarded = append(forwarded, args[i+1:]...)
			break
		}
		switch {
		case a == "--model" && i+1 < len(args):
			i++
			requestedModel = args[i]
		case strings.HasPrefix(a, "--model="):
			requestedModel = strings.TrimPrefix(a, "--model=")
		case a == "--binary" && i+1 < len(args):
			i++
			binaryPath = args[i]
		case strings.HasPrefix(a, "--binary="):
			binaryPath = strings.TrimPrefix(a, "--binary=")
		case a == "--upstream" && i+1 < len(args):
			i++
			upstreamOverride = args[i]
		case strings.HasPrefix(a, "--upstream="):
			upstreamOverride = strings.TrimPrefix(a, "--upstream=")
		case a == "--lang" && i+1 < len(args):
			i++
			langFlag = args[i]
		case strings.HasPrefix(a, "--lang="):
			langFlag = strings.TrimPrefix(a, "--lang=")
		case a == "--zh-dict" && i+1 < len(args):
			i++
			zhDictFlag = args[i]
		case strings.HasPrefix(a, "--zh-dict="):
			zhDictFlag = strings.TrimPrefix(a, "--zh-dict=")
		default:
			forwarded = append(forwarded, a)
		}
	}

	stateDir := config.StateDir()
	resolvedBin, err := resolveAgyBinary(binaryPath, stateDir)
	if err != nil {
		return err
	}
	binaryPath = resolvedBin
	lang, zhDict := resolveLangSettings(langFlag, zhDictFlag, stateDir)

	conns, err := config.LoadConnections(stateDir)
	if err != nil {
		return err
	}
	prov := makeTokenProvider(stateDir, conns)
	mode, err := config.ReadMode(stateDir)
	if err != nil {
		return err
	}

	geminiRoot := filepath.Join(stateDir, "gemini")
	if err := config.EnsureDir(geminiRoot); err != nil {
		return err
	}
	baseArgs := []string{"--gemini_dir", geminiRoot, "--app_data_dir", "agy-lab-cli"}
	env := filteredChildEnv(conns)

	if mode == "google" {
		cp, err := proxy.StartCloudProxy(stateDir, upstreamOverride, prov)
		if err != nil {
			return err
		}
		defer cp.Close()
		env = append(env, "CLOUD_CODE_URL="+cp.URL, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1")
		var cmdArgs []string
		cmdArgs = append(cmdArgs, baseArgs...)
		if requestedModel != "" {
			cmdArgs = append(cmdArgs, "--model", requestedModel)
		}
		cmdArgs = append(cmdArgs, forwarded...)
		return execChild(binaryPath, cmdArgs, env, lang, zhDict)
	}

	// Local mode
	var variants []proxy.ModelVariant
	for _, c := range conns {
		variants = append(variants, proxy.VariantsFor(c)...)
	}
	if len(variants) == 0 {
		return fmt.Errorf("no models configured in %s (run 'agylab init')", filepath.Join(stateDir, config.ConnectionsFile))
	}
	selected := variants[0].ID
	if requestedModel != "" {
		found := ""
		for _, v := range variants {
			if v.ID == requestedModel || v.ID == proxy.ModelPrefix+requestedModel || v.Label == requestedModel {
				found = v.ID
				break
			}
		}
		if found == "" {
			return fmt.Errorf("model %q not found in connections.json", requestedModel)
		}
		selected = found
	}

	rt, err := proxy.StartLocalRuntime(stateDir, prov)
	if err != nil {
		return err
	}
	defer rt.Close()

	settingsJSON, err := rt.BuildSettingsJSON()
	if err != nil {
		return err
	}
	sessDir, err := os.MkdirTemp(stateDir, "session-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(sessDir)
	settingsPath := filepath.Join(sessDir, "settings.json")
	if err := config.AtomicWriteFile(settingsPath, settingsJSON, 0o600); err != nil {
		return err
	}

	env = append(env, "GEMINI_API_KEY="+rt.AccessKey, "GOOGLE_GEMINI_BASE_URL="+rt.URL)
	var cmdArgs []string
	cmdArgs = append(cmdArgs, baseArgs...)
	cmdArgs = append(cmdArgs, "--settings", settingsPath, "--model", selected)
	cmdArgs = append(cmdArgs, forwarded...)
	return execChild(binaryPath, cmdArgs, env, lang, zhDict)
}

func filteredChildEnv(conns []config.Connection) []string {
	blocked := map[string]bool{
		"GEMINI_API_KEY": true, "GOOGLE_GEMINI_BASE_URL": true, "GOOGLE_API_KEY": true,
		"AGY_ADC_AUTH": true, "AGY_LLM_GATEWAY_URL": true, "AGY_CLI_CDE_AUTH_ACTION": true,
		"CLOUD_CODE_URL": true,
	}
	for _, c := range conns {
		if c.APIKeyEnv != "" {
			blocked[c.APIKeyEnv] = true
		}
	}
	var out []string
	var noProxy []string
	for _, kv := range os.Environ() {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k, v := kv[:idx], kv[idx+1:]
		if blocked[k] {
			continue
		}
		if k == "NO_PROXY" || k == "no_proxy" {
			if v != "" {
				noProxy = append(noProxy, v)
			}
			continue
		}
		out = append(out, kv)
	}
	noProxy = append(noProxy, "127.0.0.1", "localhost")
	np := strings.Join(noProxy, ",")
	out = append(out, "AGY_CLI_DISABLE_AUTO_UPDATE=true", "NO_PROXY="+np, "no_proxy="+np)
	return out
}

func resolveAgyBinary(flagVal, stateDir string) (string, error) {
	if b := strings.TrimSpace(flagVal); b != "" {
		return b, nil
	}
	if b := strings.TrimSpace(os.Getenv("AGY_LAB_AGY_BINARY")); b != "" {
		return b, nil
	}
	if meta, _, err := config.LoadInstallMeta(stateDir); err == nil && strings.TrimSpace(meta.Binary) != "" {
		return strings.TrimSpace(meta.Binary), nil
	}
	if p, err := exec.LookPath("agy"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("no agy binary found (pass --binary or set AGY_LAB_AGY_BINARY or run patch.py --with-agylab)")
}

func resolveLangSettings(flagLang, flagDict, stateDir string) (string, string) {
	settings := config.LoadSettings(stateDir)
	lang := strings.ToLower(strings.TrimSpace(flagLang))
	if lang == "" {
		lang = strings.ToLower(strings.TrimSpace(os.Getenv("AGY_LAB_LANG")))
	}
	if lang == "" {
		lang = strings.ToLower(strings.TrimSpace(settings.Lang))
	}
	if lang == "" {
		lang = "en"
	}
	dict := strings.TrimSpace(flagDict)
	if dict == "" {
		dict = strings.TrimSpace(os.Getenv("AGY_LAB_ZH_DICT"))
	}
	if dict == "" {
		dict = strings.TrimSpace(settings.ZhDict)
	}
	return lang, dict
}

func execChild(binary string, args, env []string, lang, zhDict string) error {
	cmd := exec.Command(binary, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = env
	var outTr, errTr *zh.TranslateWriter
	if lang == "zh" && !zh.ShouldBypassTranslation(args) {
		dict, err := zh.NewDictionary(zhDict)
		if err != nil {
			return err
		}
		outTr = zh.NewTranslateWriter(os.Stdout, dict)
		errTr = zh.NewTranslateWriter(os.Stderr, dict)
		cmd.Stdout = outTr
		cmd.Stderr = errTr
	}
	err := cmd.Run()
	if outTr != nil {
		_ = outTr.Flush()
	}
	if errTr != nil {
		_ = errTr.Flush()
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitCodeError{code: exitErr.ExitCode()}
		}
		return err
	}
	return nil
}

func runStatusLine(args []string) error {
	fs := flag.NewFlagSet("statusline", flag.ContinueOnError)
	install := fs.Bool("install", false, "install agylab statusline into settings.json")
	profile := fs.String("profile", "", "CLI profile dir (default ~/.gemini/antigravity-cli)")
	convID := fs.String("conversation", "", "conversation UUID")
	noColor := fs.Bool("no-color", false, "disable ANSI color escapes")
	langFlag := fs.String("lang", "", "output language (en|zh)")
	cycle := fs.Bool("cycle-limit", false, "cycle configured preset context cap (256K -> 512K -> 1M)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	stateDir := config.StateDir()
	lang, _ := resolveLangSettings(*langFlag, "", stateDir)
	if *cycle {
		next, err := contextspeed.CycleConfiguredLimit(stateDir)
		if err != nil {
			return err
		}
		fmt.Printf("Context preset limit: %d\n", next)
		return nil
	}
	if *install {
		exe, err := os.Executable()
		if err != nil {
			exe = "agylab"
		}
		cmd := posixSingleQuote(exe) + " statusline"
		if *noColor {
			cmd += " --no-color"
		}
		if lang == "zh" {
			cmd += " --lang zh"
		}
		path, err := contextspeed.InstallStatusLine(*profile, cmd)
		if err != nil {
			return err
		}
		fmt.Printf("Installed statusLine into %s\n", path)
		return nil
	}
	fi, err := os.Stdin.Stat()
	isTTY := err == nil && (fi.Mode()&os.ModeCharDevice) != 0
	stdinData := contextspeed.ReadStdinWithTimeout(os.Stdin, isTTY, 200*time.Millisecond)
	snap, err := contextspeed.Collect(context.Background(), *profile, stateDir, *convID, stdinData, time.Now().UTC())
	if err != nil {
		return err
	}
	fmt.Println(contextspeed.FormatStatusLine(snap, *noColor, lang))
	return nil
}

func runMonitor(args []string) error {
	fs := flag.NewFlagSet("monitor", flag.ContinueOnError)
	once := fs.Bool("once", false, "print one snapshot and exit")
	watch := fs.Bool("watch", false, "refresh every 2s until interrupted")
	profile := fs.String("profile", "", "CLI profile dir")
	convID := fs.String("conversation", "", "conversation UUID")
	langFlag := fs.String("lang", "", "output language (en|zh)")
	interval := fs.Duration("interval", 2*time.Second, "watch refresh interval")
	if err := fs.Parse(args); err != nil {
		return err
	}
	stateDir := config.StateDir()
	lang, _ := resolveLangSettings(*langFlag, "", stateDir)
	if !*watch || *once {
		snap, err := contextspeed.Collect(context.Background(), *profile, stateDir, *convID, nil, time.Now().UTC())
		if err != nil {
			return err
		}
		fmt.Print(contextspeed.FormatMonitor(snap, lang))
		return nil
	}
	for {
		snap, err := contextspeed.Collect(context.Background(), *profile, stateDir, *convID, nil, time.Now().UTC())
		if err != nil {
			return err
		}
		fmt.Print("\x1b[2J\x1b[H")
		fmt.Print(contextspeed.FormatMonitor(snap, lang))
		time.Sleep(*interval)
	}
}

func runErrors(args []string) error {
	fs := flag.NewFlagSet("errors", flag.ContinueOnError)
	listMode := fs.Bool("list", false, "list errored conversation groups (TSV)")
	viewMode := fs.Bool("view", false, "print formatted error report to stdout")
	exportPath := fs.String("export", "", "export redacted error report to a new 0600 file")
	convID := fs.String("conversation", "", "conversation UUID")
	all := fs.Bool("all", false, "include all recent errored conversations")
	filterText := fs.String("filter", "", "substring filter")
	filterCode := fs.String("code", "", "error code filter")
	days := fs.Int("days", agerrors.DefaultRetentionDays, "retention days")
	profile := fs.String("profile", "", "CLI profile dir")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *convID == "" && fs.NArg() > 0 {
		*convID = strings.TrimSpace(fs.Arg(0))
	}
	recs, warns, err := agerrors.Collect(context.Background(), agerrors.QueryOptions{
		ProfileDir:     *profile,
		StateDir:       config.StateDir(),
		ConversationID: *convID,
		All:            *all,
		Days:           *days,
		FilterText:     *filterText,
		FilterCode:     *filterCode,
	})
	if err != nil {
		return err
	}
	for _, w := range warns {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
	if len(recs) == 0 {
		fmt.Println("No CLI conversation errors found.")
		return nil
	}
	if *listMode {
		fmt.Print(agerrors.FormatListTSV(recs))
		return nil
	}
	rep := agerrors.FormatReport(recs, "1.5.22")
	if *exportPath != "" {
		if err := agerrors.WriteExclusiveReport(*exportPath, rep); err != nil {
			return err
		}
		fmt.Printf("Exported %d error record(s) to %s\n", len(recs), *exportPath)
		return nil
	}
	if *viewMode {
		fmt.Print(rep)
		return nil
	}
	defaultOut := filepath.Join(".", fmt.Sprintf("Antigravity-Lab-CLI-Errors-%s.txt", time.Now().UTC().Format("20060102T150405Z")))
	if err := agerrors.WriteExclusiveReport(defaultOut, rep); err != nil {
		return err
	}
	fmt.Printf("Exported %d error record(s) to %s\n", len(recs), defaultOut)
	return nil
}

func makeTokenProvider(stateDir string, conns []config.Connection) *proxy.EnvTokenProvider {
	client := siwc.NewClient(stateDir)
	return &proxy.EnvTokenProvider{
		Conns: conns,
		ChatGPTToken: func(ctx context.Context) (string, error) {
			return client.GetAccessToken(ctx)
		},
	}
}

func runChatGPT(args []string) error {
	sub := "status"
	if len(args) > 0 {
		sub = args[0]
		args = args[1:]
	}
	client := siwc.NewClient(config.StateDir())
	if iss := strings.TrimSpace(os.Getenv("AGY_LAB_SIWC_ISSUER")); iss != "" {
		client.Issuer = iss
	}
	switch sub {
	case "status", "list":
		list, err := client.List()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("No ChatGPT accounts stored.")
			return nil
		}
		for _, a := range list {
			mark := " "
			if a.Active {
				mark = "*"
			}
			fmt.Printf("%s %s\tstatus=%s\tsharing=%v\temail=%s\n", mark, a.ID, a.Status, a.Sharing, a.Email)
		}
		return nil
	case "login":
		fs := flag.NewFlagSet("chatgpt login", flag.ContinueOnError)
		printURL := fs.Bool("print-url", false, "print PKCE authorization URL and exit without blocking")
		hint := fs.String("login-hint", "", "optional email login hint")
		if err := fs.Parse(args); err != nil {
			return err
		}
		sess, err := client.BeginLogin(context.Background(), nil, *hint)
		if err != nil {
			return err
		}
		if *printURL {
			fmt.Println(sess.AuthURL)
			_ = sess.Close()
			return nil
		}
		fmt.Printf("Open this URL in your browser to sign in with ChatGPT:\n%s\n", sess.AuthURL)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		summary, err := sess.WaitAndExchange(ctx, nil)
		if err != nil {
			return err
		}
		fmt.Printf("Signed in as %s (id=%s, sharing=%v)\n", summary.Email, summary.ID, summary.Sharing)
		return nil
	case "use":
		if len(args) != 1 {
			return fmt.Errorf("usage: agylab chatgpt use <id|email>")
		}
		if err := client.Use(args[0]); err != nil {
			return err
		}
		fmt.Printf("Active ChatGPT account set to %s\n", args[0])
		return nil
	case "logout":
		target := ""
		if len(args) > 0 {
			target = args[0]
		}
		if err := client.Logout(context.Background(), target); err != nil {
			return err
		}
		fmt.Println("Signed out of ChatGPT account.")
		return nil
	default:
		return fmt.Errorf("usage: agylab chatgpt [login [--print-url]|list|use <id>|logout|status]")
	}
}

func runAccounts(args []string) error {
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
		args = args[1:]
	}
	stateDir := config.StateDir()
	mgr := accounts.NewManager(stateDir, accounts.DefaultIsolatedTargets(stateDir))
	switch sub {
	case "list", "status":
		list, err := mgr.List()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("No isolated Google accounts stored.")
			return nil
		}
		for _, a := range list {
			mark := " "
			if a.Current {
				mark = "*"
			}
			fmt.Printf("%s %s\thasAccess=%v\tneedsRefresh=%v\n", mark, a.Email, a.HasAccess, a.NeedsRefresh)
		}
		return nil
	case "save":
		email, err := mgr.SaveCurrent()
		if err != nil {
			return err
		}
		fmt.Printf("Saved isolated Google account: %s\n", email)
		return nil
	case "switch":
		if len(args) != 1 {
			return fmt.Errorf("usage: agylab accounts switch <email>")
		}
		email := args[0]
		if os.Getenv("AGY_LAB_IN_RESTART_HOOK") == "" {
			if st, err := supervisor.ClientHealth(stateDir); err == nil && st.Running {
				if strings.ContainsAny(email, "'\"`$\\;|&><\n\r\t ") {
					return fmt.Errorf("invalid email argument for supervised switch")
				}
				exe, err := os.Executable()
				if err != nil {
					exe = "agylab"
				}
				hookCmd := fmt.Sprintf("AGY_LAB_IN_RESTART_HOOK=1 AGY_LAB_CLI_HOME=%s %s accounts switch %s", posixSingleQuote(stateDir), posixSingleQuote(exe), posixSingleQuote(email))
				if _, err := supervisor.ClientRestart(stateDir, hookCmd); err != nil {
					return err
				}
				fmt.Printf("Switched isolated Google slot to %s (via supervisor restart)\n", email)
				return nil
			}
		}
		if err := mgr.Switch(email); err != nil {
			return err
		}
		fmt.Printf("Switched isolated Google slot to %s\n", email)
		return nil
	case "import":
		if len(args) != 1 {
			return fmt.Errorf("usage: agylab accounts import <file>")
		}
		n, err := mgr.ImportProfiles(args[0])
		if err != nil {
			return err
		}
		fmt.Printf("Imported %d isolated Google account(s).\n", n)
		return nil
	case "export":
		if len(args) != 1 {
			return fmt.Errorf("usage: agylab accounts export <file>")
		}
		n, err := mgr.ExportProfiles(args[0])
		if err != nil {
			return err
		}
		fmt.Printf("Exported %d isolated Google account(s) to %s\n", n, args[0])
		return nil
	case "remove":
		if len(args) != 1 {
			return fmt.Errorf("usage: agylab accounts remove <email>")
		}
		if err := mgr.Remove(args[0]); err != nil {
			return err
		}
		fmt.Printf("Removed isolated Google account %s\n", args[0])
		return nil
	case "refresh":
		if len(args) != 1 {
			return fmt.Errorf("usage: agylab accounts refresh <email>")
		}
		st, err := mgr.VerifyOrRefresh(context.Background(), args[0])
		if err != nil {
			return err
		}
		fmt.Printf("Account %s: %s\n", args[0], st)
		return nil
	default:
		return fmt.Errorf("usage: agylab accounts [list|status|save|switch <email>|import <file>|export <file>|remove <email>|refresh <email>]")
	}
}

func runSync(args []string) error {
	sub := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "preview sync operations without modifying files")
	backupDir := fs.String("backup-dir", "", "backup directory for merge conflicts")
	source := fs.String("source", "", "official Gemini/app dir (default ~/.gemini/antigravity-cli)")
	target := fs.String("target", "", "isolated Lab app dir (default <stateDir>/gemini/agy-lab-cli)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	stateDir := config.StateDir()
	officialApp := strings.TrimSpace(*source)
	if officialApp == "" {
		officialApp = config.DefaultCLIGeminiRoot()
	}
	labApp := strings.TrimSpace(*target)
	if labApp == "" {
		labApp = filepath.Join(stateDir, "gemini", "agy-lab-cli")
	}
	officialGemini := filepath.Dir(officialApp)
	labGemini := filepath.Dir(labApp)

	switch sub {
	case "status":
		mode, err := agysync.ReadHistoryMode(stateDir)
		if err != nil {
			return err
		}
		out := map[string]any{
			"mode":           mode,
			"officialAppDir": officialApp,
			"labAppDir":      labApp,
			"officialGemini": officialGemini,
			"labGemini":      labGemini,
			"sharedConfig":   []string{"GEMINI.md", "skills", filepath.Join("config", "skills")},
			"historyDirs":    agysync.HistoryDirs,
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return nil
	case agysync.ModeShared:
		cfgRep, err := agysync.EnsureSharedConfig(labGemini, officialGemini, *dryRun)
		if err != nil {
			return err
		}
		histRep, err := agysync.SetHistoryLinkMode(stateDir, labApp, officialApp, agysync.ModeShared, *dryRun)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(map[string]any{"sharedConfig": cfgRep, "history": histRep}, "", "  ")
		fmt.Println(string(b))
		return nil
	case agysync.ModeSeparate:
		histRep, err := agysync.SetHistoryLinkMode(stateDir, labApp, officialApp, agysync.ModeSeparate, *dryRun)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(histRep, "", "  ")
		fmt.Println(string(b))
		return nil
	case "merge":
		rep, err := agysync.MergeBidirectional(labApp, officialApp, *backupDir, *dryRun)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		return nil
	default:
		return fmt.Errorf("usage: agylab sync [status|shared|separate|merge] [--dry-run] [--backup-dir DIR] [--source DIR] [--target DIR]")
	}
}

func runSSH(args []string) error {
	var host, workspace, upstream string
	var dryRun bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--dry-run":
			dryRun = true
		case a == "--workspace" && i+1 < len(args):
			i++
			workspace = args[i]
		case strings.HasPrefix(a, "--workspace="):
			workspace = strings.TrimPrefix(a, "--workspace=")
		case a == "--upstream" && i+1 < len(args):
			i++
			upstream = args[i]
		case strings.HasPrefix(a, "--upstream="):
			upstream = strings.TrimPrefix(a, "--upstream=")
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown flag %q\nusage: agylab ssh <host> [--workspace DIR] [--upstream URL] [--dry-run]", a)
		case host == "":
			host = a
		default:
			return fmt.Errorf("unexpected argument %q\nusage: agylab ssh <host> [--workspace DIR] [--upstream URL] [--dry-run]", a)
		}
	}
	if host == "" {
		return fmt.Errorf("usage: agylab ssh <host> [--workspace DIR] [--upstream URL] [--dry-run]")
	}
	stateDir := config.StateDir()
	cfg, err := remote.ResolveSSHConfig(host)
	if err != nil {
		return err
	}
	routeKey := cfg.RouteKey()
	if dryRun {
		rec, ok, err := remote.LookupForward(stateDir, routeKey)
		if err != nil {
			return err
		}
		out := map[string]any{
			"host":          host,
			"sshConfig":     cfg,
			"routeKey":      routeKey,
			"persisted":     ok,
			"remotePort":    rec.Port,
			"marker":        rec.Marker,
			"tokenRedacted": true,
			"sshArgs":       remote.BuildSSHCommandArgs(host, rec.Port, 0),
			"workspace":     workspace,
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	rec, err := remote.GetOrCreateForward(stateDir, routeKey)
	if err != nil {
		return err
	}

	conns, err := config.LoadConnections(stateDir)
	if err != nil {
		return err
	}
	prov := makeTokenProvider(stateDir, conns)
	cp, err := proxy.StartCloudProxy(stateDir, upstream, prov)
	if err != nil {
		return err
	}
	defer cp.Close()

	gate, err := remote.StartProxyGate(rec.Token, rec.Marker, http.HandlerFunc(cp.ServeForwarded))
	if err != nil {
		return err
	}
	defer gate.Close()

	sshArgs := remote.BuildSSHCommandArgs(host, rec.Port, gate.Port)
	bootstrap := remote.BootstrapEnvScript(rec.Port, rec.Token, rec.Marker, workspace)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cmd := exec.CommandContext(ctx, "ssh", sshArgs...)
	cmd.Stdin = strings.NewReader(bootstrap)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runWSL(args []string) error {
	sub := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	switch sub {
	case "status":
		st := remote.DetectWSL()
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return nil
	case "list":
		st := remote.DetectWSL()
		for _, d := range st.Distros {
			fmt.Println(d)
		}
		return nil
	case "path":
		if len(args) != 1 {
			return fmt.Errorf("usage: agylab wsl path <path>")
		}
		fmt.Println(remote.TranslatePath(args[0]))
		return nil
	case "probe":
		if len(args) != 1 {
			return fmt.Errorf("usage: agylab wsl probe <port>")
		}
		var port int
		if _, err := fmt.Sscanf(args[0], "%d", &port); err != nil || port <= 0 || port > 65535 {
			return fmt.Errorf("invalid port %q", args[0])
		}
		ok := remote.ProbeLoopback(port, 500*time.Millisecond)
		fmt.Printf("127.0.0.1:%d reachable=%v\n", port, ok)
		if !ok {
			return fmt.Errorf("loopback port %d unreachable", port)
		}
		return nil
	case "open":
		if len(args) < 1 {
			return fmt.Errorf("usage: agylab wsl open <distro> [--cd DIR] [--dry-run] [-- cmd...]")
		}
		distro := args[0]
		var cdDir string
		var dryRun bool
		var cmdArgs []string
		for i := 1; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				cmdArgs = append(cmdArgs, args[i+1:]...)
				break
			}
			switch {
			case a == "--cd" && i+1 < len(args):
				i++
				cdDir = args[i]
			case strings.HasPrefix(a, "--cd="):
				cdDir = strings.TrimPrefix(a, "--cd=")
			case a == "--dry-run":
				dryRun = true
			default:
				cmdArgs = append(cmdArgs, a)
			}
		}
		if len(cmdArgs) == 0 {
			cmdArgs = []string{"agy"}
		}
		wslArgs := remote.BuildWSLLaunchArgs(distro, cdDir, cmdArgs)
		if dryRun {
			b, _ := json.MarshalIndent(map[string]any{"command": "wsl.exe", "args": wslArgs}, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		exe, err := exec.LookPath("wsl.exe")
		if err != nil {
			return fmt.Errorf("wsl.exe not found on PATH: %w", err)
		}
		cmd := exec.Command(exe, wslArgs...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	default:
		return fmt.Errorf("usage: agylab wsl [status|list|path <p>|probe <port>|open <distro> [--cd DIR] [--dry-run] [-- cmd...]]")
	}
}

func runSupervisor(args []string) error {
	var binaryPath, langFlag, zhDictFlag string
	var forwarded []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			forwarded = append(forwarded, args[i+1:]...)
			break
		}
		switch {
		case a == "--binary" && i+1 < len(args):
			i++
			binaryPath = args[i]
		case strings.HasPrefix(a, "--binary="):
			binaryPath = strings.TrimPrefix(a, "--binary=")
		case a == "--lang" && i+1 < len(args):
			i++
			langFlag = args[i]
		case strings.HasPrefix(a, "--lang="):
			langFlag = strings.TrimPrefix(a, "--lang=")
		case a == "--zh-dict" && i+1 < len(args):
			i++
			zhDictFlag = args[i]
		case strings.HasPrefix(a, "--zh-dict="):
			zhDictFlag = strings.TrimPrefix(a, "--zh-dict=")
		default:
			forwarded = append(forwarded, a)
		}
	}
	stateDir := config.StateDir()
	bin, err := resolveAgyBinary(binaryPath, stateDir)
	if err != nil {
		return err
	}
	lang, zhDict := resolveLangSettings(langFlag, zhDictFlag, stateDir)

	sup := supervisor.New(stateDir, bin, forwarded, os.Environ())
	sup.Stdin = os.Stdin
	var outTr, errTr *zh.TranslateWriter
	if lang == "zh" && !zh.ShouldBypassTranslation(forwarded) {
		dict, err := zh.NewDictionary(zhDict)
		if err != nil {
			return err
		}
		outTr = zh.NewTranslateWriter(os.Stdout, dict)
		errTr = zh.NewTranslateWriter(os.Stderr, dict)
		sup.Stdout = outTr
		sup.Stderr = errTr
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	err = sup.Start(ctx)
	if outTr != nil {
		_ = outTr.Flush()
	}
	if errTr != nil {
		_ = errTr.Flush()
	}
	return err
}

func runHealth() error {
	st, err := supervisor.ClientHealth(config.StateDir())
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	fmt.Println(string(b))
	return nil
}

func runRestart(args []string) error {
	fs := flag.NewFlagSet("restart", flag.ContinueOnError)
	hook := fs.String("hook", "", "optional shell command executed while supervised process is stopped")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := supervisor.ClientRestart(config.StateDir(), *hook)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	fmt.Println(string(b))
	return nil
}

func runLang(args []string) error {
	stateDir := config.StateDir()
	cur := config.LoadSettings(stateDir)
	if len(args) == 0 {
		lang, dictPath := resolveLangSettings("", "", stateDir)
		dict, err := zh.NewDictionary(dictPath)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(map[string]any{
			"lang":        lang,
			"zhDict":      dictPath,
			"dictEntries": dict.Count(),
		}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	target := strings.ToLower(strings.TrimSpace(args[0]))
	if target != "zh" && target != "en" {
		return fmt.Errorf("usage: agylab lang [zh|en] [--dict PATH]")
	}
	fs := flag.NewFlagSet("lang", flag.ContinueOnError)
	dictFlag := fs.String("dict", cur.ZhDict, "optional path to antigravity-zh JSON file or locales directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	dict, err := zh.NewDictionary(*dictFlag)
	if err != nil {
		return err
	}
	cur.Lang = target
	cur.ZhDict = strings.TrimSpace(*dictFlag)
	if err := config.SaveSettings(stateDir, cur); err != nil {
		return err
	}
	fmt.Printf("Language set to %s (zh dictionary entries=%d)\n", target, dict.Count())
	return nil
}
