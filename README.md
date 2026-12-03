# `delegate-to-pi` — Antigravity CLI Skill

A supported, local-only Antigravity CLI (`agy`) skill that lets `agy` delegate bounded, self-contained coding subtasks to a separate local `pi` coding-agent process (`agy -> pi -> results back`) while keeping `agy`'s context window clean via a `context-mode`-inspired 4 KB SQLite FTS5 output sandbox.

All code, configuration, and runtime state live inside this skill directory (`~/.gemini/config/skills/delegate-to-pi/`). Nothing is installed into `pi`, and neither `agy` nor `pi` is modified.

---

## Architecture

```text
agy (sole orchestrator & reviewer)
  │  lean brief (paths + line ranges + done-criteria)
  ▼
scripts/delegate.py
  ├── 1. Preflight Guard (settings + .pi/ scan + allowlist + hard blocklist + key presence)
  ├── 2. Env Scrubber (allowlist-only: PATH, HOME, USER, SHELL, LANG, TERM + optional OPENCODE_API_KEY)
  ├── 3. Concurrency Lock (flock, max 3 slots) + Isolated Worktree & --session-dir
  ├── 4. Subprocess: `pi -p --provider <p> --model <m> --session-dir <dir> -- <prompt>`
  ├── 5. Headless Completion Check (exit code 0 + valid <400-token result.json)
  └── 6. SQLite FTS5 Indexer (`runs.db`, porter unicode61) + 4 KB Context Fold
  │  direct output (<= 4 KB) OR folded summary + top 2 snippets + search cmd
  ▼
agy (inspects git diff, runs tests, accepts or discards)
```

---

## Setup Guide

### 1. Configure `opencode-go` credentials for `pi`

Use either option (never commit or paste API keys into files or prompts):

- **Option A — Environment variable** in your shell profile:
  ```bash
  export OPENCODE_API_KEY="<your-opencode-go-key>"
  ```
- **Option B — Pi credential store**:
  ```bash
  pi auth login opencode-go
  ```
  This stores credentials in `~/.pi/agent/auth.json`. `delegate.py` never opens or reads `auth.json` — it checks file existence and runs `pi auth check --provider opencode-go --no-refresh --json` (without `--credentials`) to verify readiness.

### 2. Verify with `preflight`

```bash
python3 ~/.gemini/config/skills/delegate-to-pi/scripts/delegate.py preflight --workdir .
```

A passing check prints JSON confirming the resolved `provider`, `model`, `auth_source`, `auth_type` (e.g. `api_key`), scanned config files, and the minimal `clean_env_keys` list that will be passed to `pi`.

> **Note on Antigravity's Terminal Sandbox**: By default, `agy`'s sandbox mounts `~/.gemini/` read-only and blocks outbound network calls. Because `delegate.py run` invokes `pi` (which calls `opencode-go` over HTTPS) and writes to `.state/runs.db` inside `~/.gemini/config/skills/delegate-to-pi/`, `agy` will request permission to run `delegate.py` outside the sandbox (or auto-approve once you allow `python3 ~/.gemini/config/skills/delegate-to-pi/scripts/delegate.py`). Use `--state-dir <path>` if you want to store `runs.db` in an alternate local path.

### 3. Optional customization (`config.json`)

Edit [config.json](./config.json) to adjust:
- `allowed_providers`: defaults to `["opencode-go"]`. Add other self-configured providers only if they are non-Google/non-Antigravity and you manage their credentials yourself. Blocklisted patterns always override the allowlist.
- `allowed_models`: optional allowlist of specific models (empty = any model under `allowed_providers`).
- `default_thinking`: default `"medium"` (balances reasoning quality and turnaround time without tripping upstream stream body timeouts; override per run with `--thinking`).
- `timeout_seconds`: default `480` (8 minutes wall-clock cap).
- `idle_timeout_seconds`: default `150` (fails fast if session logs, stdio, and worktree files stay completely frozen, e.g. upstream `UND_ERR_BODY_TIMEOUT`).
- `active_grace_seconds`: default `60` (one-time extension if `pi` had filesystem/session activity within the last 20s when `timeout_seconds` hits).
- `replace_trigger_bytes`: default `4096` (4 KB fold threshold).
- `max_snippet_bytes`: default `800`.
- `max_concurrency`: default `3`.
- `retention_days` / `max_retained_runs`: automatic FTS5 cleanup thresholds (default `14` days / `100` runs).

---

## Coexistence with Pi Extensions (`ponytail`, `context-mode`, `pi-subagents`, etc.)

This skill is designed to be **100% read-only on Pi** and preserve your existing Pi setup:

- **Extensions stay enabled**: `delegate.py` invokes `pi -p` without `--no-extensions`, `--no-skills`, or `--no-tools`. Your installed packages (`ponytail`, `context-mode`, `pi-subagents`, `pi-web-access`, etc.) load normally.
- **Native session isolation without breaking `HOME`**: `pi` v1.7.0 natively supports `--session-dir <dir>`. Each delegation gets `.state/runs/<run_id>/session/` via `--session-dir`, while `HOME` stays intact so `~/.pi/agent/auth.json`, `~/.pi/agent/settings.json`, and `~/.pi/agent/npm/` remain visible to `pi`.
- **Resilient structured reporting**: Extensions (such as `ponytail` or `context-mode`) can alter or annotate terminal stdout. Instead of relying solely on stdout parsing, the delegation contract instructs `pi` to write a compact JSON file (`status`, `files_modified`, `tests_run`, `notes`) to a per-run `result.json` path. Headless completion requires both exit code `0` and a valid `result.json`.
- **Headless safety with `pi-subagents`**: Pi may freely use synchronous foreground subagents (`scout`, `worker`, `reviewer`) internally during a run. The contract forbids leaving detached/async or scheduled background jobs behind so `pi -p` exits cleanly with complete results.
- **Subagent model compliance**: Preflight scans `~/.pi/agent/settings.json`, `<repo>/.pi/settings.json`, `~/.pi/agent/extensions/subagent/config.json`, and `~/.pi/agent/agents/**/*.md` + `<repo>/.pi/agents/**/*.md` so no subagent override can silently route to an unallowlisted or blocklisted provider.

---

## Parallel Execution & Git Worktrees

Concurrency is capped at **3** active delegations via kernel-managed `fcntl.flock` lock slots in `.state/locks/`. If a process crashes, the OS releases its lock automatically.

For concurrent or risky edits in a git repo, use `--worktree`:

```bash
python3 ~/.gemini/config/skills/delegate-to-pi/scripts/delegate.py run \
  --repo /path/to/repo \
  --worktree \
  --brief "Fix edge case in src/parser.py lines 80-120 and add unit tests in tests/test_parser.py."
```

What happens:
1. Creates an isolated worktree at `.state/worktrees/<run_id>` on branch `pi-delegate/<run_id>` (or `--branch <name>`).
2. Runs `pi` strictly inside that worktree; never runs `git commit`, `git push`, or `git merge`.
3. Captures `git diff --stat` and full `git diff` (including newly created untracked files) and archives them in `runs.db`.
4. `agy` reviews the diff and tests in the worktree, then merges/cherry-picks or discards it:
   ```bash
   # Review inside worktree
   git -C <worktree_path> status
   git -C <worktree_path> diff

   # Remove worktree after accepting or discarding
   python3 ~/.gemini/config/skills/delegate-to-pi/scripts/delegate.py purge --run <run_id> --remove-worktrees
   ```

---

## How the 4 KB FTS5 Folding & Throttled Search Work

Inspired by `context-mode`'s *"run, then replace + FTS5 index"* pattern using Python's stdlib `sqlite3` (zero external dependencies):

1. **Always Archive**: Every run's `result.json`, `stdout`, `stderr`, and full `git diff` are chunked by Markdown headings, `diff --git` file headers, and intact fenced code blocks (`<= 4096 B` per chunk) and indexed into `.state/runs.db` using FTS5 with `tokenize='porter unicode61'`.
2. **Direct Return (`<= 4096 B`)**: Small outputs return directly to `agy` without an extra round-trip.
3. **4 KB Fold (`> 4096 B`)**: Large outputs (verbose test failures, big diffs) are folded down to:
   - Compact status header (`run_id`, `status`, `exit_code`, `provider/model`, `workdir`, `worktree_branch`)
   - Compact structured `result.json`
   - `git diff --stat`
   - Top 2 BM25-matched error/summary snippets (`<= 800 B` each)
   - Exact `delegate.py search --run <run_id> --q "<query>"` command
4. **Progressive Search Throttling** (tracked per `run_id` in `runs.db`):
   - **Calls 1–3**: up to 3 BM25-ranked snippets (`<= 800 B` each) with `[source | heading]` context.
   - **Calls 4–8**: 1 BM25-ranked snippet (`<= 400 B`).
   - **Calls 9+**: blocked with exit code `3` and a message directing `agy` to inspect modified files directly.
5. **Auto-Cleanup & Manual Purge**: Each `run` automatically purges index rows and `.state/runs/<run_id>` directories older than `retention_days` (default `14`) or beyond `max_retained_runs` (default `100`). Auto-cleanup never deletes git worktrees so unreviewed edits are never lost.

---

## CLI Reference

```bash
# Check compliance, credentials readiness, & model catalog match
python3 scripts/delegate.py preflight --workdir /path/to/repo [--model <id>] [--skip-model-check]

# Run a delegated subtask
python3 scripts/delegate.py run \
  --repo /path/to/repo --worktree \
  --brief-file /path/to/brief.md \
  [--provider opencode-go] [--model <id>] [--thinking medium] \
  [--timeout 480] [--idle-timeout 150] [--grace-seconds 60] [--lock-wait 30]

# Inspect active, recent, or orphaned runs with live heartbeat & session diagnostics
python3 scripts/delegate.py status [--run <run_id>] [--limit 10]

# Search indexed output of a folded run
python3 scripts/delegate.py search --run <run_id> --q "AssertionError parser" [--source stderr]

# Purge old, orphaned, or specific runs (and delete worktrees + pi-delegate/* branches)
python3 scripts/delegate.py purge [--days 14] [--keep 100] [--run <run_id>] [--orphans] [--all] [--remove-worktrees]
```
