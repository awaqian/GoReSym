# Antigravity CLI (`agy`) Patch & Companion Scripts

This directory contains `patch.py` for patching Antigravity CLI (`agy`) using GoReSym symbols, `download.ps1` for fetching release binaries, `rehydrate_after_compact.py` as an opt-in companion hook for post-compaction context recovery, and `export_cli_errors.py` as a read-only CLI conversation error exporter.

## 1. Binary Patcher (`patch.py`)

`patch.py` uses GoReSym JSON symbol output (`UserFunctions` and `StdFunctions`) plus Capstone disassembly to locate and patch 14 validated targets across PE (`windows/amd64`, `windows/arm64`), ELF (`linux/amd64`, `linux/arm64`), and Mach-O (`darwin/arm64`).

> **Important:** Always run `patch.py` against the **original unpatched** `agy` binary and its matching GoReSym JSON file. Never overwrite a running binary in place without keeping a backup of the original.

### Usage

```sh
# 1. Generate GoReSym symbol JSON from the original binary
./bin/goresym /path/to/agy.orig > agy.json

# 2. Validate targets with a dry-run (always start from agy.orig)
scripts/agy/.venv/bin/python scripts/agy/patch.py --dry-run agy.json /path/to/agy.orig

# 3. Write patched binary to a separate output path
scripts/agy/.venv/bin/python scripts/agy/patch.py agy.json /path/to/agy.orig --output /path/to/agy.patched
```

### Validated Targets (14 Targets, `agy 1.5.21` & `1.5.22`)

All 14 targets apply cleanly (`14/14`) to original unpatched `linux/amd64` binaries for both `agy 1.5.21` and `agy 1.5.22`:

- **Admin/cloud overrides & project settings (9 targets):** `applyAdminControlsOverridesUnlocked`, `applyCloudPermissionOverridesUnlocked`, `OverrideCascadeConfig`, `OverrideCascadeConfigWithSnapshot`, `ApplyPermissionModel`, `ApplyPermissionModelWithSnapshot`, `IsPermissionPresetLocked`, `projectSettingsFor`, `IsOptionDisallowed`.
- **Context window & UI unlock (2 targets):**
  - `store.(*Store).AutoCompactWindow`: bypasses the auth-method (`"gemini_api_key"`) and whitelist gate (`VA 0xb337ac5` on `1.5.21` `linux/amd64`).
  - `model.SelectorModel.offersContextWindow`: returns `true` unconditionally (`VA 0xb5fd780: 49 89 e4 -> b0 01 c3`) so `/model` offers the Context selector (`Default` / `256K` / `512K` / `900K`) for all models.
- **Auto-update disable (1 target):** `updater.triggerUpdateShared` takes the existing disabled path without reading `AGY_CLI_DISABLE_AUTO_UPDATE`.
- **Command assessor & custom-agent trajectory (2 targets):** `CommandAssessorEnabled`, `isCustomAgentTrajectory`.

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

## 3. Audit vs `Fanch-hui/agy-lab` (`agy 1.5.21` & `1.5.22` `linux/amd64`)

An audit of `agy-1.5.21.orig` and `agy-1.5.22.orig` (`linux/amd64`) against `Fanch-hui/agy-lab` (MIT, commit `c935d28863304d93ded07459263477c57fdd2a0e`, targeting desktop `2.35.1`–`2.37.0` and CLI `1.5.16`) confirmed `scripts/agy/patch.py` needs **no** new binary targets:

1. **`utils.GetCheckpointConfig` 256K cap (`scripts/bundle_context.py`) intentionally NOT added to default `patch.py`:**
   - The exact 21-byte x86-64 fallback cap sequence (`8b54244c 81fa00e80300 be00e80300 0f42f2 89742450`, `cmovb esi, edx` -> `mov esi, edx; nop`) exists in `google3/third_party/jetski/cortex/utils/utils.GetCheckpointConfig` (`1.5.21` at `0x8e98ffe` / `cmovb` `0x8e9900d`; `1.5.22` at `0x8f817fe` / `cmovb` `0x8f8180d`).
   - Disassembly of `(*ServerBackend).buildCascadeConfigInternal` (`0xa3973a9..0xa39743a`) and `config.resolveDefaultCheckpointConfig` (`0x8f13239..0x8f13261`) confirms explicit `/model` Context choices (`256K` / `512K` / `900K`, unlocked by `patch.py` targets #10–#11) and `AGY_CLI_AUTO_COMPACT_OVERRIDE` already override `CheckpointConfig.MaxInputTokens` via `MergeConfigsDedup`. Lifting the 256K fallback cap without `agy-lab`'s local proxy bounding `maxTokens` would push `Default` auto-compaction on 1M native Google models to `~934K–960K`, risking excessive long-context quota consumption.
2. **CLI credential isolation (`scripts/bundle_cli*.py`) rejected:** Tied to `agy 1.5.16` SHA-256 and hardcoded RVAs (`cave_rva 0xB191400`, 16 LEA + 2 length patches). Broken by version drift in `1.5.21`/`1.5.22` (`authstore.pluginKeychain.*` was refactored into `keychainStore.*` / `overflowStore.*` / `geminiAPIKeyStore.*`, and `PT_LOAD[0]` grew to `0xbf233c0` / `0xc0a2550`), and only needed when running an isolated fork profile.
3. **Embedded renderer `main.js` role filter (`scripts/renderer_patch.py`) & `plugins/agy-context-speed.lab.patch` rejected:** `agy-context-speed.lab.patch` (109 KB) is a unified diff for 12 JS/HTML/CSS files in the external Electron sidecar `Fanch-hui/agy-context-speed` (`58ea9dd`), not a binary patch. Repacking the 4 MB zlib-compressed `main.js` webview bundle inside the Go binary is brittle and unnecessary for the Go TUI CLI.
4. **Standalone Lab runtime features outside GoReSym CLI patcher scope:** Third-party OpenAI-compatible proxy (`cli-launcher`/`cli-runtime`/`provider*`/`native-route`/`responses`/`model-discovery`), Orchestrator cloud proxy (`orchestrator-roles.cjs`), CLI request inventory (`cli-requests*`), prompt-stability (`prompt-stability`), ChatGPT sign-in (`siwc*`), Google/ChatGPT multi-account switcher (`google-*`, `ls-restart`), desktop history-sync, SSH/WSL remote builds, and Chinese UI (`zh.cjs`) are standalone runtime/desktop tools rather than binary patches.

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

- **Intentionally excluded:** Desktop Electron meter/dashboard/quota UI, `language_server` desktop/SSH/WSL isolation, third-party OpenAI/ChatGPT/Google multi-account proxy runtime, and `antigravity-zh` localization are separate tools outside the CLI GoReSym scope.
- **Attribution:**
  - `rehydrate_after_compact.py` is ported under the **MIT License** from `antigravity-context-viewer` v0.9.3 (originally inspired by the community design at `https://agy-rehydrate.pages.dev/`).
  - `export_cli_errors.py` is ported under the **MIT License** from `Fanch-hui/agy-lab` (commit `c935d28863304d93ded07459263477c57fdd2a0e`).
