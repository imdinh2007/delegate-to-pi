---
name: delegate-to-pi
description: >-
  Delegate a bounded, self-contained coding subtask to a local `pi` coding-agent
  process on user-configured allowlisted providers (`opencode-go`) with a local
  4 KB SQLite FTS5 output sandbox. Activate ONLY when the user explicitly asks
  to delegate to `pi`, or when a coding subtask is clearly bounded, isolated,
  and suitable for parallel or external execution while Antigravity remains the
  sole orchestrator and reviewer.
---

# Delegate to Pi (`delegate-to-pi`)

Antigravity (`agy`) remains the **sole orchestrator**: plan the work, split bounded
subtasks, launch `pi` via [delegate.py](./scripts/delegate.py), inspect every diff
and test result, and decide whether to accept, iterate, or discard changes.

## Hard Guardrails

- **One-way boundary**: `agy -> delegate.py -> pi -p -> results back`. Never ask `pi` to call `agy` or any Antigravity/Google OAuth endpoint.
- **Provider allowlist**: `pi` runs ONLY on allowlisted providers (`opencode-go` by default). Preflight aborts on any blocklisted or unallowlisted config.
- **Secret blindness**: Never read, print, or log `OPENCODE_API_KEY` or `~/.pi/agent/auth.json`.
- **Read-only on Pi**: Never modify `~/.pi/agent/` or pass `--no-extensions`; let Pi's installed extensions load normally.
- **No blind acceptance**: Never auto-commit or merge without inspecting `git diff` and running verification tests.

## Orchestration Workflow

1. **Plan & Route by Break-Even Topology**:
   - **1–2 coupled files**: single `delegate.py --worktree` (`--thinking low` for spec'd edits, `medium` for complex logic).
   - **2–3 independent files**: parallel `agy` `delegate.py --worktree` (cap `3`) — ~4.4× faster & 31% cheaper than `pi-subagents`.
   - **`>= 4` disjoint targets**: `pi-subagents` in 1 worktree (`async: false`), **never spawning `reviewer`** or external-CLI agents (`claude-code*`, `codex-exec*`, `cursor-agent*`), capping child thinking `<= medium`.
   - Target outbound briefs `<= 2 KB` (exact paths, line ranges, contracts, done-criteria; never paste whole files).
2. **Preflight & Isolate Execution**:
   - `preflight` checks compliance, auth readiness, and `opencode-go/deepseek-v4.1-flash` (`default_model`) via a 24h local catalog cache (`--skip-model-check` to bypass).
   - For git repos (especially parallel runs, cap `3`), pass `--repo <path> --worktree` so each run gets an isolated worktree + branch (`pi-delegate/<run_id>`). For non-git tasks, pass `--workdir <dir>`.
3. **Run Delegation**:
   ```bash
   python3 ~/.gemini/config/skills/delegate-to-pi/scripts/delegate.py run \
     --repo /path/to/repo --worktree --thinking low \
     --brief-file /path/to/brief.md
   ```
   Defaults from `config.json`: `--model deepseek-v4.1-flash`, `--thinking medium`, `--timeout 480`, `--idle-timeout 150`, `--grace-seconds 60`.
   Exit codes: `0` = `done`, `2` = `blocked`, `1` = `failed` / `cancelled` / preflight abort.
4. **Live Observability & Post-Compaction Recovery**:
   - Never wrap `delegate.py` stdout inside `agy` `ctx_execute` (avoids double-folding). Keep `agy` steady-state `< 120K` tokens.
   - Check active/recent runs or recover lossless checkpoint (`tests_run`, `notes`, `changed_symbols`, `diff_stat`, `usage`) in 1 call:
     ```bash
     python3 ~/.gemini/config/skills/delegate-to-pi/scripts/delegate.py status --checkpoint [--run <run_id>]
     ```
   - On timeout/failure, `delegate.py` kills the process group, prints `Session Diagnostics`, and lists partial unverified files.
5. **Inspect Output (Direct vs 4 KB Fold) & Search**:
   - Payloads `<= 4096 B` return inline; larger ones fold to status/tokens, JSON report, `diff --stat`, top 2 non-result FTS5 snippets (`<= 800 B`), and `search`:
   ```bash
   python3 ~/.gemini/config/skills/delegate-to-pi/scripts/delegate.py search \
     --run <run_id> --q "<keywords>" [--source stdout|stderr|git_diff|result]
   ```
   Throttle per `run_id`: **1–3** (3 snippets `<= 800 B`), **4–8** (1 snippet `<= 400 B`), **9+** (blocked).
6. **Mandatory Review & Verification**:
   - Inspect `git status`/`git diff` in `workdir`, run tests yourself, then merge/cherry-pick, re-delegate, or discard.
7. **Cleanup (Worktrees, Branches & Orphans)**:
   ```bash
   python3 ~/.gemini/config/skills/delegate-to-pi/scripts/delegate.py purge --run <run_id> --remove-worktrees
   ```
   Use `--orphans --remove-worktrees` to clean up cancelled or disk-only runs.

## Lean Outbound Brief Template

Keep briefs goal-oriented—specify *what* and *done-criteria*, not which Pi tools to invoke:

```markdown
Goal: <one concise sentence>
Scope:
- <rel/path/file.py> (lines 40-115): <intended change>
- <rel/path/test_file.py>: <tests to add/update>
Constraints:
- Do not touch files outside Scope unless required for imports/types.
- No new third-party dependencies.
Done criteria:
- <test command> passes cleanly.
- Edge cases handled: <bullet list>.
```

## Reference Docs

- Setup, extension coexistence, worktrees, FTS5: [README.md](./README.md) | Clause 6 rules: [COMPLIANCE.md](./COMPLIANCE.md)
