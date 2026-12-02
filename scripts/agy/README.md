# Antigravity CLI (`agy`) Patch & Companion Scripts

This directory contains `patch.py` for patching Antigravity CLI (`agy`) using GoReSym symbols, `download.ps1` for fetching release binaries, `rehydrate_after_compact.py` as an opt-in companion hook for post-compaction context recovery, and `export_cli_errors.py` as a read-only CLI conversation error exporter.

## 1. Binary Patcher (`patch.py`)

`patch.py` uses GoReSym JSON symbol output (`UserFunctions` and `StdFunctions`) plus Capstone disassembly to locate and patch 15 cross-platform targets (14 original + 256K checkpoint cap) across PE (`windows/amd64`, `windows/arm64`), ELF (`linux/amd64`, `linux/arm64`), and Mach-O (`darwin/arm64`), plus x86-64 Orchestrator role unlock (`--no-orchestrator`), embedded renderer ZIP `ROLE_FILTER` (`--no-renderer`), and opt-in Linux x86-64 CLI storage isolation (`--isolate-storage`).

> **Important:** Always run `patch.py` against the **original unpatched** `agy` binary and its matching GoReSym JSON file. Never overwrite a running binary in place without keeping a backup of the original.

### Usage

```sh
# 1. Generate GoReSym symbol JSON from the original binary
./bin/goresym /path/to/agy.orig > agy.json

# 2. Validate targets with a dry-run (always start from agy.orig)
scripts/agy/.venv/bin/python scripts/agy/patch.py --dry-run agy.json /path/to/agy.orig

# 3. Write patched binary to a separate output path
scripts/agy/.venv/bin/python scripts/agy/patch.py agy.json /path/to/agy.orig --output /path/to/agy.patched

# Optional: skip embedded renderer ZIP patch, opt-in Linux x86-64 storage isolation, or build Go agylab companion
scripts/agy/.venv/bin/python scripts/agy/patch.py --no-renderer --dry-run agy.json /path/to/agy.orig
scripts/agy/.venv/bin/python scripts/agy/patch.py --isolate-storage --dry-run agy.json /path/to/agy.orig
scripts/agy/.venv/bin/python scripts/agy/patch.py --with-agylab --isolate-storage agy.json /path/to/agy.orig --output /path/to/agy.patched
```

### Validated Targets (18 Logical Targets / 22 Default Hunks, `agy 1.5.21` & `1.5.22`)

All default targets apply cleanly (`22/22` hunks; `20/20` on re-run idempotency) to original unpatched `linux/amd64` binaries for both `agy 1.5.21` and `agy 1.5.22`:

- **Admin/cloud overrides & project settings (9 targets):** `applyAdminControlsOverridesUnlocked`, `applyCloudPermissionOverridesUnlocked`, `OverrideCascadeConfig`, `OverrideCascadeConfigWithSnapshot`, `ApplyPermissionModel`, `ApplyPermissionModelWithSnapshot`, `IsPermissionPresetLocked`, `projectSettingsFor`, `IsOptionDisallowed`.
- **Context window, checkpoint cap & UI unlock (3 targets):**
  - `store.(*Store).AutoCompactWindow`: bypasses the auth-method (`"gemini_api_key"`) and whitelist gate (`VA 0xb337ac5` on `1.5.21`, `VA 0xb4b16e5` on `1.5.22`).
  - `model.SelectorModel.offersContextWindow`: returns `true` unconditionally (`VA 0xb5fd780` on `1.5.21`, `VA 0xb775520` on `1.5.22`) so `/model` offers the Context selector (`Default` / `256K` / `512K` / `900K`) for all models.
  - `utils.GetCheckpointConfig` *(from `agy-lab`)*: removes the `256,000`-token `cmovb`/`csel` clamp (`VA 0x8e9900d` on `1.5.21`, `VA 0x8f8180d` on `1.5.22`) so Google-provider compaction follows `MaxInputTokens - max(maxOutputTokens, 40000)`.
- **Orchestrator role unlock & embedded renderer (`linux/amd64`, 3 targets / 6 hunks):**
  - `store.(*Store).Orchestrator`: flips the `"enable-orchestrator-model-selection"` check result to enabled while preserving the non-nil client guard (`VA 0xb378b09` on `1.5.21`, `VA 0xb4f2809` on `1.5.22`).
  - `store.newOrchestratorRole`: skips the outer allowed-slug loop, bypasses the `allowedSlug` `memequal` gate while keeping `eligibleOrchestratorCandidate`, and exits cleanly after one pass (3 hunks on `1.5.21` & `1.5.22`).
  - Embedded renderer `main.js` (`PK\x03\x04` ZIP entry, 548 entries total; opt-out via `--no-renderer`): removes the `&&d.has(f.modelId.replace(...,""))` `ROLE_FILTER` in the bundled webview UI and updates CRC32/compressed size in place.
- **Auto-update disable (1 target):** `updater.triggerUpdateShared` takes the existing disabled path without reading `AGY_CLI_DISABLE_AUTO_UPDATE`.
- **Command assessor & custom-agent trajectory (2 targets):** `CommandAssessorEnabled`, `isCustomAgentTrajectory`.
- **Opt-in CLI credential & fallback storage isolation (`--isolate-storage`, `linux/amd64`, +15 hunks -> 37 total):**
  - Dynamically locates a verified all-zero inter-section cave in `PT_LOAD[0]` (`google_malloc`..`.text`), writes isolated literals (`agy-lab-cli`, `.agy-cli`, `agy-lab-cli.plugins`, customizable via `--storage-names` keeping byte lengths `11,8,19`), rewrites all 11 verified RIP-relative `LEA` sites (including `NewServerBackend`/`cliTokenStorage` credential namespaces and `authstore.geminiAPIKeyFallbackPath`), bumps fallback length immediates `7 -> 8` in `DefaultKeyringMarkerPath`/`NewFileTokenStorage`, and updates the `.rela.dyn` `R_X86_64_RELATIVE` `r_addend` for `authstore.keychainStore`. Pair with `JETSKI_APP_DATA_DIR` and `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` when running an isolated profile.

## 2. Audit vs `antigravity-context-viewer` (`agy 1.5.21` `linux/amd64`)

An audit of `agy-1.5.21.orig` (`linux/amd64`) against `antigravity-context-viewer` (`unlock/agy-cli/agy-patch.py`, originally targeting `1.4.12` macOS `arm64` and `1.5.5`/`1.5.6` Windows `amd64`) confirmed:

1. **`model.SelectorModel.offersContextWindow` whitelist already covered:**
   - Both `model.SelectorModel.offersContextWindow` (`0xb5fd809`/`0xb5fd818`) and `store.(*Store).AutoCompactWindow` (`0xb3379f0`/`0xb3379fc`) load the global slice at VA `0xe12d5a0` (`len = 1` at `0xe12d5a8`).
   - `.rela.dyn` resolves `0xe12d5a0 -> 0xe11a2f0 -> 0x690e1bd` (`"Gemini 4 Argon"`, len 14).
   - `patch.py` already patches both the UI (`offersContextWindow`) and value (`AutoCompactWindow`) paths, so no duplicate whitelist patch is needed.

2. **`store.AutoCompactOverride` is already alive in `1.5.21` `linux/amd64`:**
   - In `1.4.12`, `os.Getenv("AGY_CLI_AUTO_COMPACT_OVERRIDE")` was inlined and constant-folded to `""`, leaving `strings.TrimSpace("")` (which required an `arm64`-only 16-byte patch or an `x86-64` trampoline).
   - In `1.5.21` `linux/amd64`, `store.AutoCompactOverride` (`0xb336b80..0xb336d40`) calls `store.AutoCompactOverrideSpec` (`0xb336b40..0xb336b80`), which explicitly loads `"AGY_CLI_AUTO_COMPACT_OVERRIDE"` (`VA 0x6a147b7`, len `0x1d`) and calls `os.Getenv` (`0x78731a0`) followed by `strings.TrimSpace` (`0x78a53a0`).
   - `store.(*Store).AutoCompactWindow` calls `store.AutoCompactOverride` at `0xb3379c1` before the whitelist check and returns early if non-empty. Therefore, no `x86-64` trampoline patch is needed or added to `patch.py`.

## 3. Audit & Go Rebuild vs `Fanch-hui/agy-lab` (`agy 1.5.21` & `1.5.22` `linux/amd64`)

An empirical Round 2 & Round 3 audit of `agy-1.5.21.orig` and `agy-1.5.22.orig` (`linux/amd64`) against `Fanch-hui/agy-lab` (MIT, commit `c935d28863304d93ded07459263477c57fdd2a0e`, targeting desktop `2.35.1`–`2.37.0` and CLI `1.5.16`) integrated **4 binary/renderer targets directly into `patch.py`** (`utils.GetCheckpointConfig` 256K cap lift, `(*Store).Orchestrator` + `newOrchestratorRole` role unlock, embedded renderer `main.js` `ROLE_FILTER`, and opt-in `--isolate-storage`) alongside `export_cli_errors.py`.

In Round 4, the remaining **11 `agy-lab` features** were rebuilt in pure Go (`cmd/agylab` + `internal/agylab/...`, MIT-licensed, Go stdlib only — no Node.js or Electron required) and linked directly into `patch.py` via `--with-agylab` (which compiles `./cmd/agylab` for the target `GOOS`/`GOARCH` and writes `agylab-install.json` with `0600` permissions next to the patched binary):

- **`contextspeed` (`agylab statusline`, `agylab monitor`):** Reads `StatusLineData` stdin + read-only SQLite/protobuf (`conversation_summaries.db`, `conversations/<cid>.db`) and `transcript.jsonl` to report context usage/ceiling, sliding-window decode TPS, median TTFT, cache-hit ratio, per-model metrics, and 5h/weekly quota windows; `--install` configures `"statusLine"` in `settings.json`.
- **`errors` (`agylab errors`):** Read-only SQLite + protobuf `CortexStepMetadata`/`CortexErrorDetails` extractor with `0600` redacted 7-day history (`model-errors.json`).
- **`wire` + `proxy` (`agylab init|mode|models|discover|serve`, `agylab [--model ...]`):** Local Gemini-REST-to-OpenAI (`chat` & `responses` + `SignatureStore`) runtime and `CloudProxy` fronting `daily-cloudcode-pa.googleapis.com` with placeholder slot injection and AICode experiment flag overrides.
- **`stability` (`agylab stability`):** Append-only `native-tool-catalog.json` (`0600`, file-locked, 14-day TTL), `PromptHistory` prefix freezing, and `PrefixShape` SHA-256 diagnostics.
- **`inventory` (`agylab requests`):** Structural request sampler (`MAX_DEPTH=24`, sensitive key tainting, no HTTP headers) and bounded `external-calls.jsonl` snapshots (10-run retention).
- **`siwc` (`agylab chatgpt`):** OIDC PKCE `S256` sign-in against `auth.openai.com`, `RS256` JWKS verification, AES-256-GCM encrypted token storage (`0600`), single-flight refresh, and revocation.
- **`accounts` (`agylab accounts`):** AES-256-GCM multi-account manager dedicated to `--isolate-storage` (`agy-lab-cli` / `.agy-cli`); complements `~/.local/bin/aswap` without touching `~/.gemini/antigravity-cli`, and coordinates atomic `switch` via `supervisor` when active.
- **`sync` (`agylab sync`):** Symlink `shared`/`separate` modes (`GEMINI.md`, `skills`, `config/skills`, 5 history dirs + `config/projects`, excluding `conversation_summaries.db`) plus safe non-destructive bidirectional `merge` with timestamped backups and project name collision resolution.
- **`remote` (`agylab ssh`, `agylab wsl`):** `ssh -G` parser, encrypted `ssh-forwards.json` (`0600`), `ProxyGate` (`127.0.0.1:0`, Basic `lab:<token>` + one-time probe), `ssh -R` stdin credential bootstrap, and WSL path/distro/loopback helpers.
- **`supervisor` (`agylab supervisor`, `agylab health`, `agylab restart`):** Single-flight process supervisor with Unix control socket (`supervisor.sock`, `0600`), `SIGTERM` -> 5s `SIGKILL` escalation, pre-restart atomic hooks, and `--continue`/arg-preserving respawn for in-process `agy 1.5.22` LS restarts.
- **`zh` (`agylab lang [zh|en]`, `--lang zh`, `--zh-dict`):** Built-in MIT Simplified Chinese CLI/TUI dictionary + external `antigravity-zh` JSON loader, ANSI CSI/OSC-preserving `TranslateWriter`, and automatic `--output-format json|stream-json` bypass.

## 4. Post-Compact Rehydration Companion Hook (`rehydrate_after_compact.py`)

`rehydrate_after_compact.py` (MIT-licensed, stdlib-only Python 3.10+) is an opt-in `PreInvocation` hook (not a binary patch). When a session hits a compaction `CHECKPOINT` in `transcript.jsonl`, it performs an incremental scan and streams `transcript_full.jsonl` once to inject a bounded `<systemMessage>` via `injectSteps` containing:

1. Complete user request timeline
2. Recent pre-compaction verbatim dialogue & tool call summaries
3. Active skills & spec/plan markdown docs (`SKILL.md`, `*SPEC*`, `*PLAN*`)
4. Recently modified/read workspace files (up to 3 modified + 3 read, with secret redaction)

Subsequent turns deduplicate on `done_cp_token` in `rehydrate_state.json` and return `{}` in milliseconds.

### Opt-In Hook Configuration

Add an entry to `~/.gemini/config/hooks.json` under `PreInvocation` (disabled by default):

```json
{
  "post-compact-rehydrate": {
    "enabled": true,
    "PreInvocation": [
      {
        "type": "command",
        "command": "python3 /path/to/GoReSym/scripts/agy/rehydrate_after_compact.py",
        "timeout": 10
      }
    ]
  }
}
```

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `AGY_REHYDRATE_MAX_BYTES` | `45000` | Max UTF-8 bytes for injected message (clamped `4096`–`48000`) |
| `AGY_REHYDRATE_FORK_MODE` | `explicit` | `explicit` (reads `<brain>/fork_lineage.json` or explicit parent ID) or `off` |
| `AGY_REHYDRATE_MAX_PARENT_WAITS` | `2` | Max turns to wait for parent transcript flush in `/fork` chains |
| `AGY_REHYDRATE_RESTORE_FILES` | `1` | Set `0` to disable sections 3 & 4 (specs/workspace files) |
| `AGY_REHYDRATE_ALLOW_DIRS` | empty | Extra allowed workspace directories (`os.pathsep`-delimited) |
| `AGY_REHYDRATE_INCLUDE_CMD` | `0` | Set `1` to include redacted `run_command` command lines in summaries |
| `AGY_REHYDRATE_REDACT_FILES` | `1` | Set `0` to disable inline secret redaction in restored file content |

### Security Boundaries

- Rejects relative paths, UNC paths (`//`, `\\`), `..` traversal, NUL bytes, Windows reserved device names, and symlinks (`O_NOFOLLOW` / `lstat` checks; atomic `os.replace` for `rehydrate_state.json`).
- Restricts file restoration to confirmed (`status == "DONE"`, no error) UTF-8 regular files (`<= 2 MiB`) within `workspacePaths` / `AGY_REHYDRATE_ALLOW_DIRS`, blocking `.git`, `.ssh`, `.aws`, `.env*`, keys, certificates, and binaries.
- Redacts `Bearer`, `sk-`, `gh*_`, `AKIA`, `AIza`, `xox*-`, JWTs, and credential key-value assignments, and prefixes injected content with an authority notice stating restored data is historical context only.

## 5. Read-Only CLI Error Exporter (`export_cli_errors.py`)

`export_cli_errors.py` (MIT-licensed, stdlib-only Python 3.10+) ports `agy-lab`'s CLI error exporter without requiring Node.js 22.13+ or modifying the `agy` binary. It reads `~/.gemini/antigravity-cli/conversation_summaries.db` and `conversations/*.db` using SQLite read-only URI mode (`?mode=ro`, `PRAGMA busy_timeout = 1000`), decodes protobuf `steps` (`step_type = 17` or non-empty `error_details`) and parent/subagent relationships, redacts secrets/URLs/emails/raw dumps, and writes an exclusive (`0600`) text report.

### Usage

```sh
# List conversations with errors in the last 7 days
python3 scripts/agy/export_cli_errors.py --list

# Export the most recently errored conversation group (including subagents)
python3 scripts/agy/export_cli_errors.py

# Export a specific conversation group or all recent errors to stdout / a new file
python3 scripts/agy/export_cli_errors.py <CONVERSATION_UUID> --stdout
python3 scripts/agy/export_cli_errors.py --all --output /tmp/cli-errors.txt
```

Options: `--profile DIR` (or `AGY_CLI_PROFILE_DIR`), `--days N` (default `7`), `--max-records N` (default `500`), `--stdout`, `--output FILE` (refuses to overwrite existing files).

### Security Boundaries

- Opens SQLite databases strictly read-only (`?mode=ro`), skips symlinks (`lstat`), and catches corrupt/in-flight DB errors as warnings without aborting valid conversations.
- Redacts `Bearer`/`Basic` auth headers, `api_key`/`token`/`password` assignments, `sk-`/`gsk_`/`xai-`/`gh*_`/`AKIA`/`AIza`/`ya29.`/`xox*-`/JWT tokens, URL credentials/queries/fragments, email addresses, HTML responses, and raw `messages`/`contents`/`request`/`response` dumps before formatting output (bounded to 6,000 chars per field).

## 6. Scope & Attribution

- **Go companion (`cmd/agylab` + `internal/agylab`):** Built and linked optionally via `patch.py --with-agylab`. All credentials/state files (`chatgpt-siwc*.json`, `google-accounts.json`, `ssh-forwards.json`, `model-errors.json`, `native-tool-catalog.json`, `cloud-request-inventory.json`, `agylab-install.json`) use `0600` permissions (AES-256-GCM sealed where secrets are stored) and never modify standard `~/.gemini/antigravity-cli` auth unless explicitly targeted by `agylab sync`.
- **Attribution:**
  - `rehydrate_after_compact.py` is ported under the **MIT License** from `antigravity-context-viewer` v0.9.3 (originally inspired by the community design at `https://agy-rehydrate.pages.dev/`).
  - `export_cli_errors.py` and the pure-Go `cmd/agylab` / `internal/agylab` rebuild are ported/rebuilt under the **MIT License** from `Fanch-hui/agy-lab` (commit `c935d28863304d93ded07459263477c57fdd2a0e`) and `Fanch-hui/antigravity-zh`.
