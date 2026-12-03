#!/usr/bin/env python3
"""Antigravity -> Pi bounded delegation runner with FTS5 output folding.

Hard compliance guarantees (Antigravity Additional Terms, Clause 6):
- Strictly allowlist-only scrubbed environment passed to `pi` (no AGY/Google/OAuth leakage).
- Provider allowlist + non-overridable hard blocklist checked before every run.
- One-way execution: `agy -> pi -> results back`; never wraps/patches `agy` or `pi`.
- Secret blindness: never opens or reads `~/.pi/agent/auth.json` or logs `OPENCODE_API_KEY`.
- Zero external Python dependencies (Python 3 stdlib + sqlite3 FTS5 only).
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SKILL_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = SKILL_ROOT / "config.json"

# Non-overridable compliance floor (cannot be weakened via config.json).
HARD_BLOCKED_PATTERNS: tuple[str, ...] = (
    "antigravity",
    "google-gemini-cli",
    "oauth-personal",
    "cloudcode-pa",
    "google-antigravity",
    "gemini-cli-oauth",
    "google-oauth",
    "gemini-oauth",
)
HARD_BLOCKED_ENV_PREFIXES: tuple[str, ...] = (
    "ANTIGRAVITY_",
    "GOOGLE_",
    "GEMINI_",
    "CLOUDCODE_",
)
HARD_BLOCKED_ENV_PATTERNS: tuple[str, ...] = (
    "_TOKEN",
    "_OAUTH",
)
BASE_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "HOME",
    "USER",
    "SHELL",
    "LANG",
    "TERM",
)
INHERIT_MODEL_KEYWORDS = {"inherit", "scoped", "default", "auto", "none", ""}
VALID_RESULT_STATUSES = {"done", "blocked", "failed"}
HIGH_SIGNAL_FOLD_QUERY = "traceback OR assertionerror OR critical_assert_fail OR exception OR failed OR fail OR panic OR fatal"
DEFAULT_FOLD_QUERY = "error OR warning OR blocked OR summary"


class PreflightError(RuntimeError):
    """Raised when compliance or readiness preflight checks fail."""


class ConcurrencyLimitError(RuntimeError):
    """Raised when max concurrent delegations are already active."""


def utf8_len(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def truncate_utf8(text: str, max_bytes: int, suffix: str = "…") -> str:
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    suffix_bytes = suffix.encode("utf-8")
    budget = max(0, max_bytes - len(suffix_bytes))
    trimmed = encoded[:budget].decode("utf-8", errors="ignore")
    return trimmed + (suffix if budget > 0 else "")


def load_config(config_path: Path) -> dict[str, Any]:
    if not config_path.is_file():
        raise PreflightError(f"Missing skill config file: {config_path}")
    try:
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise PreflightError(f"Failed to parse config.json: {exc}") from exc
    if not isinstance(cfg, dict):
        raise PreflightError("config.json must be a JSON object")
    return cfg


def get_state_dir(cfg: dict[str, Any], override: str | None = None) -> Path:
    raw = override or cfg.get("state_dir", ".state")
    p = Path(raw).expanduser()
    if not p.is_absolute():
        p = SKILL_ROOT / p
    p.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(p, 0o700)
    return p


def get_blocked_patterns(cfg: dict[str, Any]) -> tuple[str, ...]:
    extra = [str(x).strip().lower() for x in cfg.get("blocked_patterns", []) if str(x).strip()]
    merged = list(dict.fromkeys([*HARD_BLOCKED_PATTERNS, *extra]))
    return tuple(merged)


def get_allowed_providers(cfg: dict[str, Any]) -> list[str]:
    providers = [str(x).strip().lower() for x in cfg.get("allowed_providers", ["opencode-go"]) if str(x).strip()]
    if not providers:
        raise PreflightError("config.json allowed_providers must not be empty")
    return providers


def find_blocked_match(text: str, blocked_patterns: tuple[str, ...]) -> str | None:
    lowered = text.lower()
    for pat in blocked_patterns:
        if pat in lowered:
            return pat
    return None


def strip_thinking_suffix(model_spec: str) -> str:
    # Pi model spec supports optional ":<thinking>" suffix (off|minimal|low|medium|high|xhigh|max).
    return re.sub(r":(off|minimal|low|medium|high|xhigh|max)$", "", model_spec.strip(), flags=re.IGNORECASE)


def split_provider_model(spec: str) -> tuple[str | None, str]:
    cleaned = strip_thinking_suffix(spec)
    if "/" in cleaned:
        prov, model_id = cleaned.split("/", 1)
        return prov.strip().lower(), model_id.strip()
    return None, cleaned.strip()


def build_clean_env(cfg: dict[str, Any]) -> dict[str, str]:
    """Build a minimal allowlist-only environment for `pi`.

    Never forwards ANTIGRAVITY_*, GOOGLE_*, GEMINI_*, CLOUDCODE_*, *_TOKEN, *_OAUTH*,
    or any non-allowlisted variables. Never logs or inspects secret values.
    """
    allowed_keys = list(cfg.get("scrub_env_allowlist", BASE_ENV_ALLOWLIST))
    secret_keys = list(cfg.get("optional_secret_env_vars", ["OPENCODE_API_KEY"]))
    blocked_prefixes = tuple(
        dict.fromkeys(
            [*HARD_BLOCKED_ENV_PREFIXES, *(str(p).upper() for p in cfg.get("blocked_env_prefixes", []))]
        )
    )
    blocked_patterns = tuple(
        dict.fromkeys(
            [*HARD_BLOCKED_ENV_PATTERNS, *(str(p).upper() for p in cfg.get("blocked_env_patterns", []))]
        )
    )

    clean: dict[str, str] = {}
    for key in allowed_keys:
        if key in os.environ:
            clean[key] = os.environ[key]
    for skey in secret_keys:
        val = os.environ.get(skey)
        if val is not None and val.strip():
            clean[skey] = val

    # Defense-in-depth scrub assertion.
    for key in list(clean.keys()):
        ku = key.upper()
        if any(ku.startswith(pref) for pref in blocked_prefixes) or any(pat in ku for pat in blocked_patterns):
            del clean[key]
    return clean


def discover_project_pi_dirs(workdir: Path) -> list[Path]:
    """Find `.pi` directories walking from workdir up to git root (stopping before HOME)."""
    home = Path.home().resolve()
    cur = workdir.resolve()
    git_root: Path | None = None
    res = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(cur),
        capture_output=True,
        text=True,
    )
    if res.returncode == 0 and res.stdout.strip():
        git_root = Path(res.stdout.strip()).resolve()

    found: list[Path] = []
    while True:
        if cur == home:
            break
        pi_dir = cur / ".pi"
        if pi_dir.is_dir():
            found.append(pi_dir)
        if git_root is not None and cur == git_root:
            break
        if cur.parent == cur:
            break
        cur = cur.parent
    return found


def parse_frontmatter_models(md_text: str) -> list[tuple[str, str]]:
    """Extract (field, value) pairs for provider/model fields from Markdown YAML frontmatter."""
    if not md_text.startswith("---"):
        return []
    end_idx = md_text.find("\n---", 3)
    if end_idx == -1:
        return []
    fm = md_text[3:end_idx]
    extracted: list[tuple[str, str]] = []
    for line in fm.splitlines():
        m = re.match(r"^\s*(provider|model|models|fallbackModels|runner)\s*:\s*(.+?)\s*$", line)
        if not m:
            continue
        key, raw_val = m.group(1), m.group(2).strip().strip("\"'")
        if raw_val.startswith("[") and raw_val.endswith("]"):
            for item in raw_val[1:-1].split(","):
                item_clean = item.strip().strip("\"'")
                if item_clean:
                    extracted.append((key, item_clean))
        elif raw_val:
            extracted.append((key, raw_val))
    return extracted


def _extract_providers_from_settings(data: dict[str, Any], source_label: str) -> list[tuple[str, str]]:
    """Return list of (provider, origin) referenced in a Pi settings.json object."""
    refs: list[tuple[str, str]] = []
    dp = data.get("defaultProvider")
    if isinstance(dp, str) and dp.strip():
        refs.append((dp.strip().lower(), f"{source_label}:defaultProvider"))
    dm = data.get("defaultModel")
    if isinstance(dm, str) and dm.strip():
        prov, _ = split_provider_model(dm)
        if prov:
            refs.append((prov, f"{source_label}:defaultModel"))

    enabled = data.get("enabledModels")
    if isinstance(enabled, list):
        for entry in enabled:
            if isinstance(entry, str) and "/" in entry:
                prov, _ = split_provider_model(entry)
                if prov:
                    refs.append((prov, f"{source_label}:enabledModels"))

    sub = data.get("subagents")
    if isinstance(sub, dict):
        sdp = sub.get("defaultProvider")
        if isinstance(sdp, str) and sdp.strip():
            refs.append((sdp.strip().lower(), f"{source_label}:subagents.defaultProvider"))
        sdm = sub.get("defaultModel")
        if isinstance(sdm, str) and sdm.strip():
            prov, _ = split_provider_model(sdm)
            if prov:
                refs.append((prov, f"{source_label}:subagents.defaultModel"))
        overrides = sub.get("agentOverrides")
        if isinstance(overrides, dict):
            for agent_name, ov in overrides.items():
                if not isinstance(ov, dict):
                    continue
                op = ov.get("provider")
                if isinstance(op, str) and op.strip():
                    refs.append((op.strip().lower(), f"{source_label}:subagents.agentOverrides.{agent_name}.provider"))
                om = ov.get("model")
                if isinstance(om, str) and om.strip():
                    prov, _ = split_provider_model(om)
                    if prov:
                        refs.append((prov, f"{source_label}:subagents.agentOverrides.{agent_name}.model"))
        scope = sub.get("modelScope")
        if isinstance(scope, dict):
            agents_scope = scope.get("agents")
            if isinstance(agents_scope, dict):
                for agent_name, cfg_obj in agents_scope.items():
                    if isinstance(cfg_obj, dict) and isinstance(cfg_obj.get("allow"), list):
                        for item in cfg_obj["allow"]:
                            if isinstance(item, str) and "/" in item:
                                prov, _ = split_provider_model(item)
                                if prov:
                                    refs.append((prov, f"{source_label}:subagents.modelScope.{agent_name}"))
    return refs


def validate_model_in_catalog(
    pi_bin: str,
    clean_env: dict[str, str],
    provider: str,
    model: str,
    state_dir: Path | None = None,
    cache_ttl_s: int = 86400,
) -> tuple[bool, list[str]]:
    """Verify (provider, model) exists in `pi --list-models` (read-only, zero secrets).

    Uses a 24h local cache in `state_dir/model_cache.json` to avoid spawning `pi --list-models`
    on every run; auto-refreshes if the cache is expired or the requested model is not in cache.
    """
    target_prov = provider.strip().lower()
    target_model = model.strip().lower()
    cache_path = (state_dir / "model_cache.json") if state_dir is not None else None

    if cache_path is not None and cache_ttl_s > 0 and cache_path.is_file():
        with contextlib.suppress(Exception):
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            cached_at = float(cached.get("cached_at", 0.0))
            providers_map = cached.get("providers")
            if isinstance(providers_map, dict) and (time.time() - cached_at) < cache_ttl_s:
                prov_models = [str(m) for m in providers_map.get(target_prov, []) if isinstance(m, str)]
                if any(m.lower() == target_model for m in prov_models):
                    return True, prov_models

    try:
        res = subprocess.run(
            [pi_bin, "--list-models"],
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=15,
            stdin=subprocess.DEVNULL,
        )
    except Exception:
        return True, []
    if res.returncode != 0 or not res.stdout.strip():
        return True, []

    all_providers: dict[str, list[str]] = {}
    parsed_any = False
    for raw_line in res.stdout.splitlines():
        parts = raw_line.split()
        if len(parts) < 2:
            continue
        p_col, m_col = parts[0].strip().lower(), parts[1].strip()
        if p_col == "provider" and m_col.lower() == "model":
            continue
        parsed_any = True
        all_providers.setdefault(p_col, []).append(m_col)

    if not parsed_any:
        return True, []

    if cache_path is not None and cache_ttl_s > 0:
        with contextlib.suppress(OSError):
            tmp = cache_path.with_suffix(".json.tmp")
            tmp.write_text(
                json.dumps({"cached_at": time.time(), "providers": all_providers}, ensure_ascii=False),
                encoding="utf-8",
            )
            os.chmod(tmp, 0o600)
            os.replace(tmp, cache_path)

    prov_models = all_providers.get(target_prov, [])
    found = any(m.lower() == target_model for m in prov_models)
    return found, prov_models


def run_preflight(
    cfg: dict[str, Any],
    workdir: Path,
    cli_provider: str | None = None,
    cli_model: str | None = None,
    skip_auth_probe: bool = False,
    skip_model_check: bool = False,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """Enforce all 4 preflight guards before every delegation.

    1. Resolve provider & model from CLI + ~/.pi/agent + <repo>/.pi.
    2. Enforce hard blocklist across config, CLI, env, and .pi files (overrides allowlist).
    3. Enforce strict provider allowlist across all resolved/configured providers.
    4. Verify key presence (OPENCODE_API_KEY env or ~/.pi/agent/auth.json stat) + `pi auth check`
       without ever reading auth.json or printing any secret.
    """
    blocked_patterns = get_blocked_patterns(cfg)
    allowed_providers = get_allowed_providers(cfg)
    allowed_models = [str(m).strip().lower() for m in cfg.get("allowed_models", []) if str(m).strip()]

    # 1. Hard blocklist check on config.json's own allowlist (blocklist always wins).
    for item in [*allowed_providers, *allowed_models]:
        hit = find_blocked_match(item, blocked_patterns)
        if hit:
            raise PreflightError(
                f"COMPLIANCE BLOCK: config.json allowlist entry '{item}' matches blocked pattern '{hit}'."
            )

    # 2. Hard blocklist check on CLI arguments and non-secret PI_* env vars.
    for label, val in (("CLI --provider", cli_provider), ("CLI --model", cli_model)):
        if val:
            hit = find_blocked_match(val, blocked_patterns)
            if hit:
                raise PreflightError(f"COMPLIANCE BLOCK: {label} ('{val}') matches blocked pattern '{hit}'.")

    for k, v in os.environ.items():
        ku = k.upper()
        if ku.startswith("PI_") and not any(s in ku for s in ("KEY", "TOKEN", "SECRET", "AUTH", "PASS")):
            hit = find_blocked_match(v, blocked_patterns)
            if hit:
                raise PreflightError(f"COMPLIANCE BLOCK: env var {k} references blocked pattern '{hit}'.")

    # 3. Scan global ~/.pi/agent/ and project <repo>/.pi/ configs & agent definitions.
    # STRICTLY NEVER read auth.json or models-store.json.
    global_pi_dir = Path.home() / ".pi" / "agent"
    project_pi_dirs = discover_project_pi_dirs(workdir)

    global_settings: dict[str, Any] = {}
    project_settings: dict[str, Any] = {}
    discovered_provider_refs: list[tuple[str, str]] = []
    scanned_files: list[str] = []

    def scan_json_file(path: Path, kind: str) -> dict[str, Any] | None:
        if path.name == "auth.json" or path.name == "models-store.json":
            return None
        if not path.is_file():
            return None
        raw = path.read_text(encoding="utf-8", errors="replace")
        scanned_files.append(str(path))
        hit = find_blocked_match(raw, blocked_patterns)
        if hit:
            raise PreflightError(
                f"COMPLIANCE BLOCK: {path} contains blocked pattern '{hit}'."
            )
        try:
            obj = json.loads(raw)
        except Exception:
            return None
        if not isinstance(obj, dict):
            return None
        if kind == "settings":
            discovered_provider_refs.extend(_extract_providers_from_settings(obj, str(path)))
        elif kind == "models":
            prov_map = obj.get("providers") if isinstance(obj.get("providers"), dict) else obj
            if isinstance(prov_map, dict):
                for prov_key in prov_map.keys():
                    if isinstance(prov_key, str) and prov_key.strip():
                        discovered_provider_refs.append((prov_key.strip().lower(), f"{path}:{prov_key}"))
        elif kind == "subagent_config":
            aliases = obj.get("modelResponseAliases")
            if isinstance(aliases, dict):
                for alias_key in aliases.keys():
                    if isinstance(alias_key, str) and "/" in alias_key:
                        prov, _ = split_provider_model(alias_key)
                        if prov:
                            discovered_provider_refs.append((prov, f"{path}:modelResponseAliases"))
        return obj

    def scan_agents_dir(agents_dir: Path) -> None:
        if not agents_dir.is_dir():
            return
        for md_file in sorted(agents_dir.rglob("*.md")):
            if md_file.name == "auth.json":
                continue
            raw = md_file.read_text(encoding="utf-8", errors="replace")
            scanned_files.append(str(md_file))
            hit = find_blocked_match(raw, blocked_patterns)
            if hit:
                raise PreflightError(
                    f"COMPLIANCE BLOCK: agent definition {md_file} contains blocked pattern '{hit}'."
                )
            for field, val in parse_frontmatter_models(raw):
                low = val.lower()
                if low in INHERIT_MODEL_KEYWORDS:
                    continue
                if field == "provider":
                    discovered_provider_refs.append((low, f"{md_file}:frontmatter.provider"))
                elif field in ("model", "models", "fallbackModels"):
                    prov, _ = split_provider_model(val)
                    if prov:
                        discovered_provider_refs.append((prov, f"{md_file}:frontmatter.{field}"))

    # Global ~/.pi/agent scan
    if global_pi_dir.is_dir():
        gs = scan_json_file(global_pi_dir / "settings.json", "settings")
        if gs:
            global_settings = gs
        scan_json_file(global_pi_dir / "models.json", "models")
        scan_json_file(global_pi_dir / "extensions" / "subagent" / "config.json", "subagent_config")
        scan_agents_dir(global_pi_dir / "agents")

    # Project <repo>/.pi scan (nearest first; nearest wins for effective settings)
    for idx, pdir in enumerate(project_pi_dirs):
        ps = scan_json_file(pdir / "settings.json", "settings")
        if ps and idx == 0:
            project_settings = ps
        scan_json_file(pdir / "models.json", "models")
        for extra_json in sorted(pdir.glob("*.json")):
            if extra_json.name not in ("settings.json", "models.json", "auth.json", "models-store.json"):
                scan_json_file(extra_json, "other")
        scan_agents_dir(pdir / "agents")

    # 4. Resolve effective provider and model for this run.
    eff_provider: str | None = None
    eff_model: str | None = None

    if cli_model:
        m_prov, m_id = split_provider_model(cli_model)
        if cli_provider and m_prov and cli_provider.strip().lower() != m_prov:
            raise PreflightError(
                f"Conflicting CLI flags: --provider '{cli_provider}' vs --model '{cli_model}'."
            )
        eff_provider = (cli_provider.strip().lower() if cli_provider else None) or m_prov
        eff_model = m_id
    elif cli_provider:
        eff_provider = cli_provider.strip().lower()

    if not eff_provider:
        raw_p = project_settings.get("defaultProvider") or global_settings.get("defaultProvider")
        if isinstance(raw_p, str) and raw_p.strip():
            eff_provider = raw_p.strip().lower()

    if not eff_model:
        raw_m = cfg.get("default_model") or project_settings.get("defaultModel") or global_settings.get("defaultModel")
        if isinstance(raw_m, str) and raw_m.strip():
            m_prov, m_id = split_provider_model(raw_m)
            if not eff_provider and m_prov:
                eff_provider = m_prov
            eff_model = m_id

    if not eff_provider:
        raise PreflightError(
            "Unable to resolve active Pi provider from CLI flags or ~/.pi/agent/settings.json."
        )
    if not eff_model:
        raise PreflightError(
            "Unable to resolve active Pi model from CLI flags or ~/.pi/agent/settings.json. "
            "Pass --model <model_id> or configure defaultModel in ~/.pi/agent/settings.json."
        )

    discovered_provider_refs.append((eff_provider, "resolved_active_provider"))

    # 5. Enforce provider allowlist & blocklist across EVERY discovered reference.
    for prov, origin in discovered_provider_refs:
        hit = find_blocked_match(prov, blocked_patterns)
        if hit:
            raise PreflightError(
                f"COMPLIANCE BLOCK: provider '{prov}' ({origin}) matches blocked pattern '{hit}'."
            )
        if prov not in allowed_providers:
            raise PreflightError(
                f"PROVIDER ALLOWLIST VIOLATION: '{prov}' (from {origin}) is not in allowed_providers "
                f"{allowed_providers}."
            )

    if allowed_models:
        candidates = {eff_model.lower(), f"{eff_provider}/{eff_model.lower()}"}
        if not any(c in allowed_models for c in candidates):
            raise PreflightError(
                f"MODEL ALLOWLIST VIOLATION: '{eff_provider}/{eff_model}' not in allowed_models {allowed_models}."
            )

    # 6. Key presence check (Secret Blindness: NEVER read auth.json or log OPENCODE_API_KEY).
    env_key_present = bool(os.environ.get("OPENCODE_API_KEY", "").strip())
    auth_path = global_pi_dir / "auth.json"
    auth_file_present = auth_path.is_file() and auth_path.stat().st_size > 2
    if not env_key_present and not auth_file_present:
        raise PreflightError(
            "No credentials detected for Pi: neither OPENCODE_API_KEY is set nor ~/.pi/agent/auth.json exists. "
            "Set OPENCODE_API_KEY or run `pi auth login opencode-go`."
        )

    clean_env = build_clean_env(cfg)
    pi_bin = str(cfg.get("pi_binary", "pi"))
    if shutil.which(pi_bin, path=clean_env.get("PATH")) is None and not Path(pi_bin).is_file():
        raise PreflightError(f"Pi binary not found in PATH: '{pi_bin}'.")

    auth_type = "unprobed"
    if not skip_auth_probe:
        probe = subprocess.run(
            [pi_bin, "auth", "check", "--provider", eff_provider, "--no-refresh", "--json"],
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=20,
            stdin=subprocess.DEVNULL,
        )
        # Never print raw probe output in case of unexpected format; inspect only safe fields.
        status_val = None
        parsed_auth_type = None
        try:
            payload = json.loads(probe.stdout.strip().splitlines()[-1]) if probe.stdout.strip() else {}
            if isinstance(payload, dict):
                status_val = payload.get("status")
                parsed_auth_type = payload.get("authType")
        except Exception:
            status_val = None

        if probe.returncode != 0 or status_val != "ready":
            raise PreflightError(
                f"Pi auth check failed for provider '{eff_provider}' (status={status_val or 'unknown'}, "
                f"exit={probe.returncode}). Configure credentials via OPENCODE_API_KEY or `pi auth login {eff_provider}`."
            )
        auth_type = str(parsed_auth_type or "unknown")
        if find_blocked_match(auth_type, blocked_patterns) or "oauth" in auth_type.lower():
            raise PreflightError(
                f"COMPLIANCE BLOCK: provider '{eff_provider}' uses disallowed authType '{auth_type}'."
            )

    model_catalog_checked = False
    if not skip_auth_probe and not skip_model_check:
        cache_ttl_s = int(cfg.get("model_cache_ttl_seconds", 86400))
        found_model, available_models = validate_model_in_catalog(
            pi_bin,
            clean_env,
            eff_provider,
            eff_model,
            state_dir=state_dir,
            cache_ttl_s=cache_ttl_s,
        )
        model_catalog_checked = True
        if not found_model:
            sample = ", ".join(available_models[:12])
            more = f" (+{len(available_models) - 12} more)" if len(available_models) > 12 else ""
            hint = f" Available under '{eff_provider}': {sample}{more}." if available_models else ""
            raise PreflightError(
                f"Model '{eff_model}' not found under provider '{eff_provider}' in `pi --list-models`.{hint} "
                "Pass a listed model or --skip-model-check if intentional."
            )

    return {
        "provider": eff_provider,
        "model": eff_model,
        "auth_source": "env+auth_file" if (env_key_present and auth_file_present) else ("env" if env_key_present else "auth_file"),
        "auth_type": auth_type,
        "model_catalog_checked": model_catalog_checked,
        "scanned_files": scanned_files,
        "clean_env_keys": sorted(clean_env.keys()),
    }


@contextlib.contextmanager
def acquire_concurrency_slot(state_dir: Path, max_concurrency: int, wait_seconds: float = 0.0) -> Iterator[int]:
    locks_dir = state_dir / "locks"
    locks_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(locks_dir, 0o700)

    deadline = time.monotonic() + max(0.0, wait_seconds)
    while True:
        for slot in range(max_concurrency):
            lock_path = locks_dir / f"slot-{slot}.lock"
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                continue
            try:
                os.ftruncate(fd, 0)
                os.write(fd, f"pid={os.getpid()}\n".encode("ascii"))
                yield slot
                return
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
        if time.monotonic() >= deadline:
            raise ConcurrencyLimitError(
                f"Concurrency cap reached ({max_concurrency} active Pi delegations). "
                "Wait for an active run to finish or retry with --lock-wait <seconds>."
            )
        time.sleep(0.25)


# ---------------------------------------------------------------------------
# SQLite FTS5 Store & Markdown-Aware Chunker
# ---------------------------------------------------------------------------

def open_db(state_dir: Path) -> sqlite3.Connection:
    db_path = state_dir / "runs.db"
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    with contextlib.suppress(OSError):
        os.chmod(db_path, 0o600)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS runs (
            run_id TEXT PRIMARY KEY,
            created_at REAL NOT NULL,
            workdir TEXT NOT NULL,
            repo_root TEXT,
            worktree_branch TEXT,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            status TEXT NOT NULL,
            exit_code INTEGER,
            duration_s REAL,
            raw_bytes INTEGER NOT NULL,
            returned_bytes INTEGER NOT NULL,
            folded INTEGER NOT NULL,
            result_json TEXT,
            diff_stat TEXT,
            search_calls INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS chunks (
            chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            source TEXT NOT NULL,
            heading TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            content TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
            run_id UNINDEXED,
            source,
            heading,
            content,
            content='chunks',
            content_rowid='chunk_id',
            tokenize='porter unicode61'
        );

        CREATE TRIGGER IF NOT EXISTS chunks_ai AFTER INSERT ON chunks BEGIN
            INSERT INTO chunks_fts(rowid, run_id, source, heading, content)
            VALUES (new.chunk_id, new.run_id, new.source, new.heading, new.content);
        END;

        CREATE TRIGGER IF NOT EXISTS chunks_ad AFTER DELETE ON chunks BEGIN
            INSERT INTO chunks_fts(chunks_fts, rowid, run_id, source, heading, content)
            VALUES ('delete', old.chunk_id, old.run_id, old.source, old.heading, old.content);
        END;
        """
    )
    # Safe additive migration for existing runs.db files.
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(runs)").fetchall()}
    if "repo_root" not in cols:
        conn.execute("ALTER TABLE runs ADD COLUMN repo_root TEXT")
    if "usage_json" not in cols:
        conn.execute("ALTER TABLE runs ADD COLUMN usage_json TEXT")
    if "changed_symbols" not in cols:
        conn.execute("ALTER TABLE runs ADD COLUMN changed_symbols TEXT")
    conn.commit()
    return conn


def chunk_text_markdown_aware(text: str, default_heading: str, max_bytes: int = 4096) -> list[tuple[str, str]]:
    """Split text into chunks <= max_bytes respecting Markdown headings, git diff headers,
    and intact fenced code blocks.
    """
    if not text or not text.strip():
        return []

    lines = text.splitlines(keepends=True)
    # Step 1: group lines into atomic units: (heading_or_None, block_text, is_fence_block)
    units: list[tuple[str | None, str, bool]] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        fence_m = re.match(r"^\s*(`{3,}|~{3,})", line)
        if fence_m:
            fence = fence_m.group(1)
            fence_char = fence[0]
            fence_len = len(fence)
            buf = [line]
            i += 1
            while i < n:
                buf.append(lines[i])
                close_m = re.match(r"^\s*(`{3,}|~{3,})\s*$", lines[i])
                if close_m and close_m.group(1)[0] == fence_char and len(close_m.group(1)) >= fence_len:
                    i += 1
                    break
                i += 1
            units.append((None, "".join(buf), True))
            continue

        heading_m = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
        if heading_m:
            units.append((heading_m.group(2).strip()[:160], line, False))
            i += 1
            continue

        diff_m = re.match(r"^diff --git a/(.+?) b/(.+?)\s*$", line)
        if diff_m:
            units.append((f"diff: {diff_m.group(2).strip()[:150]}", line, False))
            i += 1
            continue

        units.append((None, line, False))
        i += 1

    # Step 2: pack units under current heading into <= max_bytes chunks.
    chunks: list[tuple[str, str]] = []
    cur_heading = default_heading
    cur_buf: list[str] = []
    cur_bytes = 0

    def flush() -> None:
        nonlocal cur_buf, cur_bytes
        if cur_buf:
            body = "".join(cur_buf).strip("\n")
            if body.strip():
                chunks.append((cur_heading, body))
            cur_buf = []
            cur_bytes = 0

    def split_oversized(heading: str, block: str, is_fence: bool) -> None:
        if not is_fence:
            # Split by lines / UTF-8 byte boundary.
            sub_buf: list[str] = []
            sub_bytes = 0
            for ln in block.splitlines(keepends=True):
                ln_b = utf8_len(ln)
                if ln_b > max_bytes:
                    if sub_buf:
                        chunks.append((heading, "".join(sub_buf).strip("\n")))
                        sub_buf, sub_bytes = [], 0
                    raw = ln.encode("utf-8", errors="replace")
                    for off in range(0, len(raw), max_bytes):
                        part = raw[off : off + max_bytes].decode("utf-8", errors="ignore")
                        if part.strip():
                            chunks.append((heading, part))
                    continue
                if sub_bytes + ln_b > max_bytes and sub_buf:
                    chunks.append((heading, "".join(sub_buf).strip("\n")))
                    sub_buf, sub_bytes = [], 0
                sub_buf.append(ln)
                sub_bytes += ln_b
            if sub_buf:
                chunks.append((heading, "".join(sub_buf).strip("\n")))
            return

        # Oversized fenced code block: preserve opening/closing fence markers on each split.
        flines = block.splitlines(keepends=True)
        open_fence = flines[0]
        close_fence = flines[-1] if len(flines) > 1 and re.match(r"^\s*(`{3,}|~{3,})\s*$", flines[-1]) else "```\n"
        inner = flines[1:-1] if len(flines) > 1 and close_fence == flines[-1] else flines[1:]
        overhead = utf8_len(open_fence) + utf8_len(close_fence) + 2
        inner_budget = max(256, max_bytes - overhead)
        sub_buf = []
        sub_bytes = 0
        for ln in inner:
            ln_b = utf8_len(ln)
            if sub_bytes + ln_b > inner_budget and sub_buf:
                chunks.append((heading, f"{open_fence}{''.join(sub_buf)}{close_fence}".strip("\n")))
                sub_buf, sub_bytes = [], 0
            if ln_b > inner_budget:
                piece = truncate_utf8(ln, inner_budget)
                chunks.append((heading, f"{open_fence}{piece}\n{close_fence}".strip("\n")))
            else:
                sub_buf.append(ln)
                sub_bytes += ln_b
        if sub_buf:
            chunks.append((heading, f"{open_fence}{''.join(sub_buf)}{close_fence}".strip("\n")))

    for new_heading, block, is_fence in units:
        if new_heading is not None:
            flush()
            cur_heading = new_heading

        b_len = utf8_len(block)
        if b_len > max_bytes:
            flush()
            split_oversized(cur_heading, block, is_fence)
            continue

        if cur_bytes + b_len > max_bytes:
            flush()
        cur_buf.append(block)
        cur_bytes += b_len

    flush()
    return chunks


def sanitize_fts_query(raw_query: str, mode: str = "and") -> str:
    """Turn arbitrary user queries (paths, errors, symbols) into safe FTS5 queries."""
    tokens = re.findall(r"[A-Za-z0-9_]+", raw_query)
    if not tokens:
        return ""
    dedup = list(dict.fromkeys(tokens))[:16]
    quoted = [f'"{tok}"' for tok in dedup]
    joiner = " AND " if mode == "and" else " OR "
    return joiner.join(quoted)


HIGH_SIGNAL_LINE_RE = re.compile(
    r"(traceback|assertionerror|critical_assert_fail|exception|failed|fail|panic:|fatal:)",
    re.IGNORECASE,
)


def extract_focused_snippet(
    content: str,
    query_tokens: list[str],
    max_bytes: int,
    source: str | None = None,
) -> str:
    if utf8_len(content) <= max_bytes:
        return content.strip()

    # 1. Prioritize high-signal failure lines; anchor on the LAST matching line so bottom
    # stack frames and buried `file:line` assertions survive max_bytes truncation.
    hit_pos = -1
    lines = content.splitlines(keepends=True)
    offset = 0
    last_high_signal_pos = -1
    for ln in lines:
        if HIGH_SIGNAL_LINE_RE.search(ln):
            last_high_signal_pos = offset
        offset += len(ln)

    if last_high_signal_pos != -1:
        hit_pos = last_high_signal_pos
    else:
        lower = content.lower()
        anchor_last = source == "stderr"
        for tok in query_tokens:
            idx = lower.rfind(tok.lower()) if anchor_last else lower.find(tok.lower())
            if idx != -1 and (
                hit_pos == -1 or (idx > hit_pos if anchor_last else idx < hit_pos)
            ):
                hit_pos = idx

    if hit_pos == -1:
        return truncate_utf8(content.strip(), max_bytes)

    # Center window around anchor (biasing slightly earlier when anchoring on bottom frames).
    back_budget = max_bytes // 2 if last_high_signal_pos != -1 or source == "stderr" else max_bytes // 3
    start = max(0, hit_pos - back_budget)
    nl = content.rfind("\n", max(0, start - 120), start)
    if nl != -1:
        start = nl + 1
    window = content[start:]
    prefix = "…" if start > 0 else ""
    body = truncate_utf8(window.strip(), max_bytes - utf8_len(prefix))
    return prefix + body


def query_run_chunks(
    conn: sqlite3.Connection,
    run_id: str,
    raw_query: str,
    limit: int,
    max_snippet_bytes: int,
    source_filter: str | None = None,
    use_raw_fts: bool = False,
    exclude_sources: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    """Run BM25-ranked FTS5 search scoped strictly to run_id."""
    tokens = re.findall(r"[A-Za-z0-9_]+", raw_query)
    candidates: list[str] = []
    if use_raw_fts and raw_query.strip():
        candidates.append(raw_query.strip())
    q_and = sanitize_fts_query(raw_query, mode="and")
    q_or = sanitize_fts_query(raw_query, mode="or")
    if q_and:
        candidates.append(q_and)
    if q_or and q_or != q_and:
        candidates.append(q_or)

    rows: list[sqlite3.Row] = []
    for fts_q in candidates:
        sql = (
            "SELECT c.source, c.heading, c.content, bm25(chunks_fts, 0.0, 1.0, 2.0, 1.0) AS rank "
            "FROM chunks_fts "
            "JOIN chunks c ON c.chunk_id = chunks_fts.rowid "
            "WHERE chunks_fts MATCH ? AND c.run_id = ? "
        )
        params: list[Any] = [fts_q, run_id]
        if source_filter:
            sql += "AND c.source = ? "
            params.append(source_filter)
        if exclude_sources:
            placeholders = ", ".join("?" for _ in exclude_sources)
            sql += f"AND c.source NOT IN ({placeholders}) "
            params.extend(exclude_sources)
        sql += "ORDER BY rank ASC LIMIT ?"
        params.append(limit)
        try:
            rows = conn.execute(sql, params).fetchall()
        except sqlite3.OperationalError:
            continue
        if rows:
            break

    results: list[dict[str, Any]] = []
    for row in rows:
        snippet = extract_focused_snippet(row["content"], tokens, max_snippet_bytes, source=row["source"])
        results.append(
            {
                "source": row["source"],
                "heading": row["heading"],
                "rank": round(float(row["rank"]), 4),
                "snippet": snippet,
            }
        )
    return results


# ---------------------------------------------------------------------------
# Git Helpers (Read-only inspection + isolated worktree creation; NEVER commits)
# ---------------------------------------------------------------------------

def is_git_repo(path: Path) -> bool:
    res = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"],
        cwd=str(path),
        capture_output=True,
        text=True,
    )
    return res.returncode == 0 and res.stdout.strip() == "true"


def resolve_git_repo_root(path: Path) -> Path | None:
    """Resolve main repository root (even if `path` is a linked git worktree)."""
    if not path.exists():
        return None
    common = subprocess.run(
        ["git", "rev-parse", "--git-common-dir"],
        cwd=str(path),
        capture_output=True,
        text=True,
    )
    if common.returncode == 0 and common.stdout.strip():
        cdir = Path(common.stdout.strip())
        if not cdir.is_absolute():
            cdir = (path / cdir).resolve()
        else:
            cdir = cdir.resolve()
        if cdir.name == ".git":
            return cdir.parent
    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(path),
        capture_output=True,
        text=True,
    )
    if top.returncode == 0 and top.stdout.strip():
        return Path(top.stdout.strip()).resolve()
    return None


def _is_noise_path(rel_path: str) -> bool:
    """Return True for Python bytecode/cache artifacts that pollute diffs when .gitignore is absent."""
    p = Path(rel_path)
    return "__pycache__" in p.parts or rel_path.endswith((".pyc", ".pyo"))


def list_git_changed_files(workdir: Path) -> list[str]:
    """Return sorted relative paths of modified (tracked) and untracked non-ignored files."""
    if not workdir.is_dir() or not is_git_repo(workdir):
        return []
    changed: set[str] = set()
    for args in (
        ["git", "diff", "--name-only"],
        ["git", "diff", "--cached", "--name-only"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    ):
        res = subprocess.run(args, cwd=str(workdir), capture_output=True, text=True)
        if res.returncode == 0:
            for ln in res.stdout.splitlines():
                rel = ln.strip()
                if rel and not _is_noise_path(rel):
                    changed.add(rel)
    return sorted(changed)


def create_isolated_worktree(
    repo_dir: Path,
    state_dir: Path,
    run_id: str,
    branch_name: str | None = None,
    base_ref: str = "HEAD",
    worktree_dir: Path | None = None,
) -> tuple[Path, str]:
    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
    )
    if top.returncode != 0:
        raise RuntimeError(f"--worktree requires a git repository (not a git repo: {repo_dir})")
    repo_root = Path(top.stdout.strip())
    branch = branch_name or f"pi-delegate/{run_id}"
    wt_path = worktree_dir or (state_dir / "worktrees" / run_id)
    wt_path.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ["git", "worktree", "add", "-b", branch, str(wt_path), base_ref],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git worktree add failed: {res.stderr.strip() or res.stdout.strip()}")
    return wt_path, branch


def capture_git_diff(workdir: Path) -> tuple[str, str]:
    """Return (diff_stat, full_diff_including_untracked) without modifying git state."""
    if not is_git_repo(workdir):
        return "", ""

    stat_res = subprocess.run(["git", "diff", "--stat"], cwd=str(workdir), capture_output=True, text=True)
    diff_res = subprocess.run(["git", "diff"], cwd=str(workdir), capture_output=True, text=True)
    untracked_res = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        cwd=str(workdir),
        capture_output=True,
        text=True,
    )

    stat_parts = [stat_res.stdout.strip()] if stat_res.stdout.strip() else []
    diff_parts = [diff_res.stdout] if diff_res.stdout.strip() else []

    untracked_files = [
        ln.strip()
        for ln in untracked_res.stdout.splitlines()
        if ln.strip() and not _is_noise_path(ln.strip())
    ]
    if untracked_files:
        stat_parts.append("Untracked new files:\n" + "\n".join(f" + {f}" for f in untracked_files))
        for rel in untracked_files:
            fpath = workdir / rel
            if not fpath.is_file():
                continue
            try:
                raw_bytes = fpath.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw_bytes[:4096]:
                diff_parts.append(f"diff --git a/{rel} b/{rel}\n[binary untracked file, {len(raw_bytes)} bytes]\n")
                continue
            text = raw_bytes[:262144].decode("utf-8", errors="replace")
            suffix = "\n[... truncated untracked file at 256 KB ...]\n" if len(raw_bytes) > 262144 else ""
            diff_parts.append(f"diff --git a/{rel} b/{rel}\nnew file\n{text}{suffix}\n")

    return "\n".join(stat_parts).strip(), "\n".join(diff_parts).strip()


# ---------------------------------------------------------------------------
# Prompt Builder, Result Validator, & Audit Logger
# ---------------------------------------------------------------------------

def build_pi_prompt(
    brief: str,
    results_path: Path,
    workdir: Path,
    timeout_s: int = 480,
    model_spec: str = "opencode-go/deepseek-v4.1-flash",
) -> str:
    return (
        f"{brief.strip()}\n\n"
        "---\n"
        f"CONTRACT ({timeout_s}s): work only in {workdir}. "
        "Never invoke `agy`, Antigravity, Google/Gemini OAuth, `git commit/push/merge`, or async background jobs. "
        f"Never spawn `claude-code*`, `codex-exec*`, `cursor-agent*`, or `reviewer` subagents; any subagents must inherit `{model_spec}` (thinking <= medium). "
        "Skip re-reading specified contracts; run only done-criteria checks. "
        f"Write raw JSON (<400 tok, no fences) to {results_path}: "
        '{"status":"done|blocked|failed","files_modified":["rel/path"],"tests_run":["cmd: result"],"notes":["<=3 terse bullets"]}. '
        "Keep stdout to 1-2 lines and exit."
    )


def _extract_usage_dict(raw_usage: Any) -> dict[str, Any]:
    if not isinstance(raw_usage, dict):
        return {"input": 0, "output": 0, "cache_read": 0, "cache_write": 0, "cost": 0.0}
    cost_raw = raw_usage.get("cost", 0.0)
    if isinstance(cost_raw, dict):
        cost_val = float(cost_raw.get("total", 0.0) or 0.0)
    else:
        try:
            cost_val = float(cost_raw or 0.0)
        except (TypeError, ValueError):
            cost_val = 0.0
    return {
        "input": int(raw_usage.get("input", 0) or 0),
        "output": int(raw_usage.get("output", 0) or 0),
        "cache_read": int(raw_usage.get("cacheRead", raw_usage.get("cache_read", 0)) or 0),
        "cache_write": int(raw_usage.get("cacheWrite", raw_usage.get("cache_write", 0)) or 0),
        "cost": round(cost_val, 6),
    }


def summarize_session_jsonl(session_dir: Path) -> dict[str, Any]:
    """Read-only summary of Pi's session JSONL and subagent artifacts for diagnostics & telemetry."""
    summary: dict[str, Any] = {
        "session_bytes": 0,
        "turns": 0,
        "tool_calls": 0,
        "last_event_ts": None,
        "last_role": None,
        "last_tool": None,
        "last_stop_reason": None,
        "last_error": None,
        "latest_mtime": 0.0,
        "usage": {"input": 0, "output": 0, "cache_read": 0, "cache_write": 0, "cost": 0.0, "turns": 0},
        "subagents": [],
    }
    if not session_dir.is_dir():
        return summary
    files = sorted(session_dir.glob("*.jsonl"), key=lambda p: p.stat().st_mtime if p.exists() else 0.0)
    if files:
        latest = files[-1]
        try:
            st = latest.stat()
            summary["session_bytes"] = st.st_size
            summary["latest_mtime"] = st.st_mtime
            lines = latest.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []

        for line in lines:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            ts = obj.get("timestamp")
            if ts:
                summary["last_event_ts"] = str(ts)
            if obj.get("type") != "message":
                continue
            msg = obj.get("message")
            if not isinstance(msg, dict):
                continue
            role = msg.get("role")
            if role:
                summary["last_role"] = str(role)
            if role == "assistant":
                summary["turns"] += 1
                summary["usage"]["turns"] += 1
                u = _extract_usage_dict(msg.get("usage"))
                summary["usage"]["input"] += u["input"]
                summary["usage"]["output"] += u["output"]
                summary["usage"]["cache_read"] += u["cache_read"]
                summary["usage"]["cache_write"] += u["cache_write"]
                summary["usage"]["cost"] = round(summary["usage"]["cost"] + u["cost"], 6)
                if msg.get("stopReason"):
                    summary["last_stop_reason"] = str(msg["stopReason"])
                if msg.get("errorMessage"):
                    summary["last_error"] = truncate_utf8(str(msg["errorMessage"]), 240)
                content = msg.get("content")
                if isinstance(content, list):
                    for block in content:
                        if isinstance(block, dict) and block.get("type") == "toolCall":
                            summary["tool_calls"] += 1
                            if block.get("name"):
                                summary["last_tool"] = str(block["name"])
            elif role == "toolResult" and msg.get("toolName"):
                summary["last_tool"] = str(msg["toolName"])

    # Aggregate child subagent telemetry from session/subagent-artifacts/*_meta.json if present.
    subagent_dir = session_dir / "subagent-artifacts"
    if subagent_dir.is_dir():
        for meta_path in sorted(subagent_dir.glob("*_meta.json")):
            with contextlib.suppress(Exception):
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    continue
                raw_u = meta.get("usage")
                u = _extract_usage_dict(raw_u)
                turns = int(
                    (raw_u.get("turns") if isinstance(raw_u, dict) else None)
                    or meta.get("turns")
                    or 0
                )
                summary["subagents"].append(
                    {
                        "agent": str(meta.get("agent") or meta_path.stem.rsplit("_", 2)[-2] if "_" in meta_path.stem else meta_path.stem),
                        "model": str(meta.get("resolvedModel") or meta.get("model") or "unknown"),
                        "turns": turns,
                        "input": u["input"],
                        "output": u["output"],
                        "cache_read": u["cache_read"],
                        "cache_write": u["cache_write"],
                        "cost": u["cost"],
                    }
                )
    return summary


_SYMBOL_DEF_RE = re.compile(
    r"^(?:async\s+)?(?:def|class|function|fn|struct|enum|impl|interface|type)\s+([A-Za-z_][A-Za-z0-9_]*)"
)


def extract_changed_symbols(full_diff: str, max_symbols: int = 40) -> list[str]:
    """Extract deduplicated `file:symbol` entries from git diff hunk headers and added definitions."""
    if not full_diff:
        return []
    symbols: list[str] = []
    seen: set[str] = set()
    current_file = ""

    def _add(sym: str) -> None:
        if not current_file or not sym:
            return
        entry = f"{current_file}:{sym}"
        if entry not in seen:
            seen.add(entry)
            symbols.append(entry)

    for line in full_diff.splitlines():
        if line.startswith("diff --git "):
            parts = line.split(" b/", 1)
            current_file = parts[1].strip() if len(parts) == 2 else ""
        elif line.startswith("@@ "):
            idx = line.find("@@", 3)
            if idx != -1:
                ctx = line[idx + 2 :].strip()
                m = _SYMBOL_DEF_RE.match(ctx)
                if m:
                    _add(m.group(1))
        elif line.startswith("+") and not line.startswith("+++ "):
            m = _SYMBOL_DEF_RE.match(line[1:].lstrip())
            if m:
                _add(m.group(1))
        if len(symbols) >= max_symbols:
            break
    return symbols


def terminate_process_group(proc: subprocess.Popen[Any], grace_s: float = 3.0) -> None:
    """Terminate a child process and its entire POSIX process group cleanly."""
    if proc.poll() is not None:
        return
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGTERM)
    except Exception:
        with contextlib.suppress(Exception):
            proc.terminate()
    deadline = time.monotonic() + grace_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.1)
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGKILL)
    except Exception:
        with contextlib.suppress(Exception):
            proc.kill()
    with contextlib.suppress(Exception):
        proc.wait(timeout=2.0)


def _latest_activity_mtime(session_dir: Path, workdir: Path, stdout_log: Path, stderr_log: Path, results_path: Path) -> float:
    """Return latest filesystem mtime across session logs, stdio logs, result.json, and git changed files."""
    latest = 0.0
    for p in (stdout_log, stderr_log, results_path):
        with contextlib.suppress(OSError):
            if p.exists():
                latest = max(latest, p.stat().st_mtime)
    if session_dir.is_dir():
        for jf in session_dir.rglob("*.jsonl"):
            with contextlib.suppress(OSError):
                latest = max(latest, jf.stat().st_mtime)
        subagent_dir = session_dir / "subagent-artifacts"
        if subagent_dir.is_dir():
            for af in subagent_dir.rglob("*"):
                with contextlib.suppress(OSError):
                    if af.is_file():
                        latest = max(latest, af.stat().st_mtime)
    for rel in list_git_changed_files(workdir)[:40]:
        with contextlib.suppress(OSError):
            fp = workdir / rel
            if fp.exists():
                latest = max(latest, fp.stat().st_mtime)
    return latest


def _write_status_heartbeat(status_path: Path, payload: dict[str, Any]) -> None:
    tmp = status_path.with_suffix(".json.tmp")
    try:
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, status_path)
    except OSError:
        pass


def run_pi_monitored(
    cmd: list[str],
    workdir: Path,
    clean_env: dict[str, str],
    run_dir: Path,
    session_dir: Path,
    results_path: Path,
    timeout_s: int,
    idle_timeout_s: int,
    active_grace_s: int,
    run_id: str,
    provider: str,
    model: str,
) -> dict[str, Any]:
    """Run Pi in an isolated process group with file-backed stdio, live heartbeat,
    idle-stall detection, and smart active-grace extension.
    """
    stdout_log = run_dir / "stdout.log"
    stderr_log = run_dir / "stderr.log"
    status_path = run_dir / "status.json"

    started_wall = time.time()
    started = time.monotonic()
    last_activity_mono = started
    last_seen_mtime = started_wall
    grace_used = False
    effective_deadline = started + max(1, timeout_s)
    timed_out_reason: str | None = None
    cancelled = False
    proc: subprocess.Popen[Any] | None = None

    prev_sigterm = signal.getsignal(signal.SIGTERM)
    prev_sigint = signal.getsignal(signal.SIGINT)

    def _on_cancel(signum: int, _frame: Any) -> None:
        nonlocal cancelled
        cancelled = True
        if proc is not None:
            terminate_process_group(proc, grace_s=2.0)

    try:
        signal.signal(signal.SIGTERM, _on_cancel)
        signal.signal(signal.SIGINT, _on_cancel)
    except ValueError:
        pass

    try:
        with open(stdout_log, "wb") as f_out, open(stderr_log, "wb") as f_err:
            proc = subprocess.Popen(
                cmd,
                cwd=str(workdir),
                env=clean_env,
                stdin=subprocess.DEVNULL,
                stdout=f_out,
                stderr=f_err,
                start_new_session=True,
            )
            last_hb = 0.0
            while True:
                rc = proc.poll()
                now_mono = time.monotonic()
                elapsed = now_mono - started

                cur_mtime = _latest_activity_mtime(session_dir, workdir, stdout_log, stderr_log, results_path)
                if cur_mtime > last_seen_mtime:
                    last_seen_mtime = cur_mtime
                    last_activity_mono = now_mono
                idle_s = now_mono - last_activity_mono

                if rc is not None:
                    break

                if cancelled:
                    terminate_process_group(proc, grace_s=2.0)
                    break

                # Write live status heartbeat every ~2s so `delegate.py status` has instant visibility.
                if now_mono - last_hb >= 2.0:
                    sess = summarize_session_jsonl(session_dir)
                    _write_status_heartbeat(
                        status_path,
                        {
                            "run_id": run_id,
                            "pid": proc.pid,
                            "status": "running",
                            "provider": provider,
                            "model": model,
                            "workdir": str(workdir),
                            "elapsed_s": round(elapsed, 1),
                            "idle_s": round(idle_s, 1),
                            "grace_used": grace_used,
                            "turns": sess["turns"],
                            "tool_calls": sess["tool_calls"],
                            "last_tool": sess["last_tool"],
                            "last_error": sess["last_error"],
                            "changed_files": list_git_changed_files(workdir)[:20],
                            "updated_at": time.time(),
                        },
                    )
                    last_hb = now_mono

                # Idle stall timeout (only after a minimum 25s startup window).
                if idle_timeout_s > 0 and elapsed >= 25.0 and idle_s >= idle_timeout_s:
                    timed_out_reason = f"idle_timeout_after_{idle_timeout_s}s"
                    terminate_process_group(proc)
                    break

                # Wall-clock timeout with optional one-time active grace window.
                if now_mono >= effective_deadline:
                    if not grace_used and active_grace_s > 0 and idle_s <= 20.0:
                        grace_used = True
                        effective_deadline = now_mono + active_grace_s
                    else:
                        timed_out_reason = f"timeout_after_{int(round(elapsed))}s"
                        terminate_process_group(proc)
                        break

                time.sleep(0.5)
    finally:
        with contextlib.suppress(ValueError):
            signal.signal(signal.SIGTERM, prev_sigterm)
            signal.signal(signal.SIGINT, prev_sigint)

    duration_s = round(time.monotonic() - started, 2)
    exit_code = -1 if (timed_out_reason or cancelled or proc is None or proc.returncode is None) else int(proc.returncode)
    stdout_text = stdout_log.read_text(encoding="utf-8", errors="replace") if stdout_log.is_file() else ""
    stderr_text = stderr_log.read_text(encoding="utf-8", errors="replace") if stderr_log.is_file() else ""
    if timed_out_reason:
        stderr_text = (stderr_text + f"\n[delegate.py] Terminated process group: {timed_out_reason}.").strip()
    elif cancelled:
        stderr_text = (stderr_text + "\n[delegate.py] Cancelled by signal (SIGINT/SIGTERM).").strip()

    sess_diag = summarize_session_jsonl(session_dir)
    _write_status_heartbeat(
        status_path,
        {
            "run_id": run_id,
            "pid": proc.pid if proc else None,
            "status": "cancelled" if cancelled else ("timed_out" if timed_out_reason else ("done" if exit_code == 0 else "failed")),
            "provider": provider,
            "model": model,
            "workdir": str(workdir),
            "elapsed_s": duration_s,
            "grace_used": grace_used,
            "timed_out_reason": timed_out_reason,
            **sess_diag,
            "updated_at": time.time(),
        },
    )

    return {
        "exit_code": exit_code,
        "duration_s": duration_s,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "timed_out_reason": timed_out_reason,
        "cancelled": cancelled,
        "grace_used": grace_used,
        "session_diag": sess_diag,
    }


def parse_and_validate_result_file(results_path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not results_path.is_file():
        return None, "missing_result_file"
    try:
        raw = results_path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError as exc:
        return None, f"unreadable_result_file: {exc}"
    if not raw:
        return None, "empty_result_file"

    # Strip accidental markdown code fence if Pi wrapped the JSON.
    if raw.startswith("```"):
        lines = raw.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            raw = "\n".join(lines[1:-1]).strip()

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"invalid_json_result_file: {exc}"

    if not isinstance(data, dict):
        return None, "result_file_not_json_object"
    status = data.get("status")
    if status not in VALID_RESULT_STATUSES:
        return None, f"invalid_status_in_result_file: {status!r}"

    def _norm_list(val: Any, max_items: int, max_item_bytes: int) -> list[str]:
        if not isinstance(val, list):
            return []
        out: list[str] = []
        for item in val[:max_items]:
            out.append(truncate_utf8(str(item).strip(), max_item_bytes))
        return out

    cleaned = {
        "status": status,
        "files_modified": _norm_list(data.get("files_modified", []), 100, 240),
        "tests_run": _norm_list(data.get("tests_run", []), 30, 240),
        "notes": _norm_list(data.get("notes", []), 3, 280),
    }
    return cleaned, None


def append_audit_log(state_dir: Path, entry: dict[str, Any]) -> None:
    """Append metadata-only audit entry (NEVER contains secrets, tokens, or env values)."""
    audit_path = state_dir / "audit.jsonl"
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    fd = os.open(str(audit_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)


def _pid_is_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _run_is_alive(
    state_dir: Path,
    run_id: str,
    hb: dict[str, Any] | None = None,
    created_at: float | None = None,
    stale_hb_s: float = 30.0,
) -> bool:
    """Determine if a run is alive across PID namespaces using heartbeat freshness, age, and PID."""
    if hb is None:
        st_path = state_dir / "runs" / run_id / "status.json"
        if st_path.is_file():
            with contextlib.suppress(Exception):
                hb = json.loads(st_path.read_text(encoding="utf-8"))
        if not isinstance(hb, dict):
            hb = {}
    now = time.time()
    updated_at = hb.get("updated_at")
    if isinstance(updated_at, (int, float)) and (now - float(updated_at)) <= stale_hb_s:
        return True
    if isinstance(created_at, (int, float)) and (now - float(created_at)) <= 10.0:
        return True
    return _pid_is_alive(hb.get("pid"))


def _remove_worktree_and_branch(wt_dir: Path, repo_root: Path | None, branch: str | None) -> tuple[bool, bool]:
    """Remove linked git worktree cleanly from repo_root, prune, and delete pi-delegate/* branch."""
    removed_wt = False
    removed_branch = False
    resolved_root = repo_root if (repo_root and repo_root.is_dir()) else resolve_git_repo_root(wt_dir)

    if wt_dir.exists():
        if resolved_root and resolved_root.is_dir():
            res = subprocess.run(
                ["git", "worktree", "remove", "--force", str(wt_dir)],
                cwd=str(resolved_root),
                capture_output=True,
                text=True,
            )
            if res.returncode != 0 and wt_dir.exists():
                shutil.rmtree(wt_dir, ignore_errors=True)
            subprocess.run(
                ["git", "worktree", "prune"],
                cwd=str(resolved_root),
                capture_output=True,
                text=True,
            )
        else:
            shutil.rmtree(wt_dir, ignore_errors=True)
        removed_wt = True

    if resolved_root and resolved_root.is_dir() and branch and branch.startswith("pi-delegate/"):
        bres = subprocess.run(
            ["git", "branch", "-D", branch],
            cwd=str(resolved_root),
            capture_output=True,
            text=True,
        )
        if bres.returncode == 0:
            removed_branch = True
    return removed_wt, removed_branch


def purge_runs(
    conn: sqlite3.Connection,
    state_dir: Path,
    days: int | None = None,
    keep: int | None = None,
    run_id: str | None = None,
    purge_all: bool = False,
    purge_orphans: bool = False,
    remove_worktrees: bool = False,
) -> dict[str, Any]:
    db_rows = {
        r["run_id"]: dict(r)
        for r in conn.execute("SELECT run_id, created_at, workdir, repo_root, worktree_branch, status FROM runs").fetchall()
    }
    disk_run_ids = {
        p.name for p in (state_dir / "runs").iterdir() if p.is_dir()
    } if (state_dir / "runs").is_dir() else set()
    disk_wt_ids = {
        p.name for p in (state_dir / "worktrees").iterdir() if p.is_dir()
    } if (state_dir / "worktrees").is_dir() else set()

    target_ids: list[str] = []
    if purge_all:
        target_ids = sorted(set(db_rows.keys()) | disk_run_ids | (disk_wt_ids if remove_worktrees else set()))
    elif run_id:
        # Always include run_id if it exists in DB OR on disk (fixes orphaned cancelled runs).
        if run_id in db_rows or run_id in disk_run_ids or run_id in disk_wt_ids:
            target_ids = [run_id]
    elif purge_orphans:
        orphan_ids: set[str] = (disk_run_ids | disk_wt_ids) - set(db_rows.keys())
        # Also detect DB rows stuck in 'running' whose heartbeat/PID is no longer alive.
        for rid, row in db_rows.items():
            if row.get("status") == "running":
                if not _run_is_alive(state_dir, rid, created_at=row.get("created_at")):
                    orphan_ids.add(rid)
        target_ids = sorted(orphan_ids)
    else:
        ids_set: set[str] = set()
        if days is not None and days >= 0:
            cutoff = time.time() - (days * 86400.0)
            for rid, row in db_rows.items():
                if row.get("status") != "running" and float(row["created_at"]) < cutoff:
                    ids_set.add(rid)
        if keep is not None and keep >= 0:
            ordered = sorted(
                (r for r in db_rows.values() if r.get("status") != "running"),
                key=lambda r: float(r["created_at"]),
                reverse=True,
            )
            for r in ordered[keep:]:
                ids_set.add(r["run_id"])
        target_ids = sorted(ids_set)

    removed_dirs = 0
    removed_worktrees = 0
    removed_branches = 0
    retained_worktrees: list[str] = []
    db_deleted = 0

    if target_ids:
        db_targets = [rid for rid in target_ids if rid in db_rows]
        if db_targets:
            placeholders = ",".join("?" for _ in db_targets)
            conn.execute(f"DELETE FROM runs WHERE run_id IN ({placeholders})", db_targets)
            conn.commit()
            db_deleted = len(db_targets)
            # Only VACUUM on full purge or large batches to avoid exclusive DB lock under concurrency.
            if purge_all or db_deleted >= 20:
                with contextlib.suppress(sqlite3.OperationalError):
                    conn.execute("VACUUM")

        for rid in target_ids:
            row = db_rows.get(rid, {})
            rdir = state_dir / "runs" / rid
            if rdir.is_dir():
                shutil.rmtree(rdir, ignore_errors=True)
                removed_dirs += 1

            wt_dir = state_dir / "worktrees" / rid
            repo_root = Path(row["repo_root"]) if row.get("repo_root") else None
            branch = row.get("worktree_branch") or f"pi-delegate/{rid}"
            if wt_dir.exists():
                if remove_worktrees:
                    rm_wt, rm_br = _remove_worktree_and_branch(wt_dir, repo_root, branch)
                    if rm_wt:
                        removed_worktrees += 1
                    if rm_br:
                        removed_branches += 1
                else:
                    retained_worktrees.append(str(wt_dir))
            elif remove_worktrees and repo_root and repo_root.is_dir() and branch.startswith("pi-delegate/"):
                _, rm_br = _remove_worktree_and_branch(wt_dir, repo_root, branch)
                if rm_br:
                    removed_branches += 1

    return {
        "purged_runs": len(target_ids),
        "db_rows_deleted": db_deleted,
        "removed_run_dirs": removed_dirs,
        "removed_worktrees": removed_worktrees,
        "removed_branches": removed_branches,
        "retained_worktrees": retained_worktrees,
    }


# ---------------------------------------------------------------------------
# Subcommand Handlers
# ---------------------------------------------------------------------------

def cmd_preflight(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    state_dir = get_state_dir(cfg, args.state_dir)
    workdir = Path(args.workdir).resolve()
    if not workdir.is_dir():
        print(f"PREFLIGHT FAILED: workdir does not exist: {workdir}", file=sys.stderr)
        return 1
    try:
        info = run_preflight(
            cfg,
            workdir=workdir,
            cli_provider=args.provider,
            cli_model=args.model,
            skip_auth_probe=args.skip_auth_probe,
            skip_model_check=args.skip_model_check,
            state_dir=state_dir,
        )
    except PreflightError as exc:
        print(f"PREFLIGHT FAILED: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **info}, indent=2))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    state_dir = get_state_dir(cfg, args.state_dir)
    replace_trigger = int(cfg.get("replace_trigger_bytes", 4096))
    max_snippet = int(cfg.get("max_snippet_bytes", 800))
    max_concurrency = int(cfg.get("max_concurrency", 3))
    timeout_s = int(args.timeout if args.timeout is not None else cfg.get("timeout_seconds", 480))
    idle_timeout_s = int(args.idle_timeout if args.idle_timeout is not None else cfg.get("idle_timeout_seconds", 150))
    active_grace_s = int(args.grace_seconds if args.grace_seconds is not None else cfg.get("active_grace_seconds", 60))
    thinking = args.thinking or cfg.get("default_thinking")

    # Read task brief.
    if args.brief:
        brief = args.brief
    elif args.brief_file:
        brief = Path(args.brief_file).read_text(encoding="utf-8")
    elif not sys.stdin.isatty():
        brief = sys.stdin.read()
    else:
        print("ERROR: Provide a task brief via --brief, --brief-file, or stdin.", file=sys.stderr)
        return 1

    if not brief.strip():
        print("ERROR: Task brief is empty.", file=sys.stderr)
        return 1

    base_dir = Path(args.repo or args.workdir or os.getcwd()).resolve()
    if not base_dir.is_dir():
        print(f"ERROR: Target directory does not exist: {base_dir}", file=sys.stderr)
        return 1

    # Mandatory preflight BEFORE spawning Pi or creating worktrees.
    try:
        pf = run_preflight(
            cfg,
            workdir=base_dir,
            cli_provider=args.provider,
            cli_model=args.model,
            skip_auth_probe=args.skip_auth_probe,
            skip_model_check=args.skip_model_check,
            state_dir=state_dir,
        )
    except PreflightError as exc:
        print(f"PREFLIGHT FAILED: {exc}", file=sys.stderr)
        return 1

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = state_dir / "runs" / run_id
    session_dir = run_dir / "session"
    results_path = run_dir / "result.json"
    brief_path = run_dir / "brief.txt"

    worktree_branch: str | None = None
    exec_workdir = base_dir
    repo_root = resolve_git_repo_root(base_dir)

    with contextlib.ExitStack() as stack:
        try:
            stack.enter_context(acquire_concurrency_slot(state_dir, max_concurrency, wait_seconds=args.lock_wait))
        except ConcurrencyLimitError as exc:
            print(f"CONCURRENCY LIMIT: {exc}", file=sys.stderr)
            return 1
        run_dir.mkdir(parents=True, exist_ok=True)
        session_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(run_dir, 0o700)
            os.chmod(session_dir, 0o700)

        if args.worktree:
            try:
                wt_custom = Path(args.worktree_dir).resolve() if args.worktree_dir else None
                exec_workdir, worktree_branch = create_isolated_worktree(
                    repo_dir=base_dir,
                    state_dir=state_dir,
                    run_id=run_id,
                    branch_name=args.branch,
                    base_ref=args.base_ref,
                    worktree_dir=wt_custom,
                )
            except Exception as exc:
                print(f"WORKTREE ERROR: {exc}", file=sys.stderr)
                return 1

        # Pre-register running row so `status` and `purge` always track active/cancelled runs.
        conn_init = open_db(state_dir)
        try:
            conn_init.execute(
                """
                INSERT INTO runs (
                    run_id, created_at, workdir, repo_root, worktree_branch, provider, model,
                    status, exit_code, duration_s, raw_bytes, returned_bytes, folded,
                    result_json, diff_stat, search_calls
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'running', NULL, 0, 0, 0, 0, NULL, '', 0)
                """,
                (
                    run_id,
                    time.time(),
                    str(exec_workdir),
                    str(repo_root) if repo_root else None,
                    worktree_branch,
                    pf["provider"],
                    pf["model"],
                ),
            )
            conn_init.commit()
        finally:
            conn_init.close()

        full_prompt = build_pi_prompt(
            brief,
            results_path,
            exec_workdir,
            timeout_s=timeout_s,
            model_spec=f"{pf['provider']}/{pf['model']}",
        )
        brief_path.write_text(full_prompt, encoding="utf-8")

        clean_env = build_clean_env(cfg)
        pi_bin = str(cfg.get("pi_binary", "pi"))
        cmd = [
            pi_bin,
            "-p",
            "--provider",
            pf["provider"],
            "--model",
            pf["model"],
            "--session-dir",
            str(session_dir),
        ]
        if thinking:
            cmd.extend(["--thinking", str(thinking)])
        cmd.extend(["--", full_prompt])

        run_res = run_pi_monitored(
            cmd=cmd,
            workdir=exec_workdir,
            clean_env=clean_env,
            run_dir=run_dir,
            session_dir=session_dir,
            results_path=results_path,
            timeout_s=timeout_s,
            idle_timeout_s=idle_timeout_s,
            active_grace_s=active_grace_s,
            run_id=run_id,
            provider=pf["provider"],
            model=pf["model"],
        )
        exit_code = run_res["exit_code"]
        duration_s = run_res["duration_s"]
        stdout_text = run_res["stdout"]
        stderr_text = run_res["stderr"]
        timed_out_reason = run_res["timed_out_reason"]
        cancelled = run_res["cancelled"]
        sess_diag = run_res["session_diag"]

        diff_stat, full_diff = capture_git_diff(exec_workdir)
        actual_changed_files = list_git_changed_files(exec_workdir)
        changed_symbols = extract_changed_symbols(full_diff)
        usage_payload = {
            "parent": sess_diag.get("usage", {}),
            "subagents": sess_diag.get("subagents", []),
        }

        # Headless completion & structured results validation.
        parsed_result, result_err = parse_and_validate_result_file(results_path)
        failure_reasons: list[str] = []
        if cancelled:
            failure_reasons.append("cancelled_by_signal")
        if timed_out_reason:
            failure_reasons.append(timed_out_reason)
        if exit_code != 0:
            failure_reasons.append(f"pi_exit_code_{exit_code}")
        if result_err:
            failure_reasons.append(result_err)

        if failure_reasons:
            final_status = "cancelled" if cancelled else "failed"
            note_lines = [f"Headless check failed: {', '.join(failure_reasons)}"]
            if sess_diag.get("last_error"):
                note_lines.append(f"Session error: {sess_diag['last_error']}")
            if actual_changed_files and parsed_result is None:
                note_lines.append(
                    f"Partial unverified edits exist in worktree ({len(actual_changed_files)} file(s)); inspect before discarding."
                )
            if parsed_result is None:
                parsed_result = {
                    "status": final_status,
                    "files_modified": actual_changed_files[:100],
                    "tests_run": [],
                    "notes": note_lines[:3],
                }
            else:
                parsed_result["status"] = final_status
                if not parsed_result.get("files_modified") and actual_changed_files:
                    parsed_result["files_modified"] = actual_changed_files[:100]
                parsed_result["notes"] = [*note_lines, *parsed_result.get("notes", [])][:3]
        else:
            assert parsed_result is not None
            final_status = parsed_result["status"]

        # Always index full raw output, stderr, result, and git diff into SQLite FTS5.
        conn = open_db(state_dir)
        try:
            result_pretty = json.dumps(parsed_result, indent=2, ensure_ascii=False)
            all_sources = [
                ("result", "structured_result", result_pretty),
                ("stdout", "pi_stdout", stdout_text),
                ("stderr", "pi_stderr", stderr_text),
                ("git_diff", "git_diff", full_diff),
            ]

            raw_bytes = sum(utf8_len(txt) for _, _, txt in all_sources)

            # Build direct (unfolded) payload to check against REPLACE_TRIGGER_BYTES (4096 B).
            header_lines = [
                f"# Pi Delegation Result [{run_id}]",
                f"- status: {final_status}",
                f"- exit_code: {exit_code}",
                f"- duration_s: {duration_s}",
                f"- provider_model: {pf['provider']}/{pf['model']}",
                f"- thinking: {thinking or 'default'}",
                f"- workdir: {exec_workdir}",
            ]
            if worktree_branch:
                header_lines.append(f"- worktree_branch: {worktree_branch}")
            if run_res["grace_used"]:
                header_lines.append("- active_grace_used: true")
            p_usage = usage_payload.get("parent", {})
            c_list = usage_payload.get("subagents", [])
            tot_in = int(p_usage.get("input", 0)) + sum(int(c.get("input", 0)) for c in c_list)
            tot_cr = int(p_usage.get("cache_read", 0)) + sum(int(c.get("cache_read", 0)) for c in c_list)
            tot_out = int(p_usage.get("output", 0)) + sum(int(c.get("output", 0)) for c in c_list)
            tot_cost = float(p_usage.get("cost", 0.0)) + sum(float(c.get("cost", 0.0)) for c in c_list)
            if tot_in or tot_cr or tot_out or tot_cost:
                header_lines.append(
                    f"- tokens: in={tot_in} cache_read={tot_cr} out={tot_out} cost=${tot_cost:.4f}"
                )
            if c_list:
                c_names = ",".join(str(c.get("agent", "?")) for c in c_list[:6])
                if len(c_list) > 6:
                    c_names += f",+{len(c_list) - 6}"
                c_cost = sum(float(c.get("cost", 0.0)) for c in c_list)
                header_lines.append(f"- subagents: {len(c_list)} ({c_names}; cost=${c_cost:.4f})")
            header_block = "\n".join(header_lines)

            diag_block = ""
            if final_status != "done":
                diag_payload = {
                    "turns": sess_diag["turns"],
                    "tool_calls": sess_diag["tool_calls"],
                    "last_event_ts": sess_diag["last_event_ts"],
                    "last_tool": sess_diag["last_tool"],
                    "last_stop_reason": sess_diag["last_stop_reason"],
                    "last_error": sess_diag["last_error"],
                    "session_bytes": sess_diag["session_bytes"],
                }
                diag_block = "## Session Diagnostics\n" + json.dumps(diag_payload, indent=2, ensure_ascii=False)

            direct_parts = [
                header_block,
                "## Structured Report\n" + result_pretty,
            ]
            if diag_block:
                direct_parts.append(diag_block)
            if diff_stat:
                direct_parts.append("## git diff --stat\n" + diff_stat)
            if stdout_text.strip():
                direct_parts.append("## stdout\n" + stdout_text.strip())
            if stderr_text.strip():
                direct_parts.append("## stderr\n" + stderr_text.strip())
            direct_payload = "\n\n".join(direct_parts) + "\n"
            direct_bytes = utf8_len(direct_payload)

            # Update pre-registered run row, then index all chunks.
            conn.execute(
                """
                UPDATE runs SET
                    status = ?, exit_code = ?, duration_s = ?, raw_bytes = ?,
                    result_json = ?, diff_stat = ?, usage_json = ?, changed_symbols = ?
                WHERE run_id = ?
                """,
                (
                    final_status,
                    exit_code,
                    duration_s,
                    raw_bytes,
                    result_pretty,
                    diff_stat,
                    json.dumps(usage_payload, ensure_ascii=False),
                    json.dumps(changed_symbols, ensure_ascii=False),
                    run_id,
                ),
            )

            total_chunks = 0
            for src_name, def_head, src_text in all_sources:
                if not src_text or not src_text.strip():
                    continue
                for c_idx, (heading, body) in enumerate(
                    chunk_text_markdown_aware(src_text, def_head, max_bytes=replace_trigger)
                ):
                    conn.execute(
                        "INSERT INTO chunks (run_id, source, heading, chunk_index, content) VALUES (?, ?, ?, ?, ?)",
                        (run_id, src_name, heading, c_idx, body),
                    )
                    total_chunks += 1
            conn.commit()

            # Decide direct vs 4 KB fold.
            folded = direct_bytes > replace_trigger
            if not folded:
                output_text = direct_payload
            else:
                snippets = query_run_chunks(
                    conn,
                    run_id=run_id,
                    raw_query=HIGH_SIGNAL_FOLD_QUERY,
                    limit=2,
                    max_snippet_bytes=max_snippet,
                    use_raw_fts=True,
                    exclude_sources=("result",),
                )
                if len(snippets) < 2:
                    more_snippets = query_run_chunks(
                        conn,
                        run_id=run_id,
                        raw_query=DEFAULT_FOLD_QUERY,
                        limit=2,
                        max_snippet_bytes=max_snippet,
                        use_raw_fts=True,
                        exclude_sources=("result",),
                    )
                    seen_snips = {(s["source"], s["heading"], s["snippet"]) for s in snippets}
                    for s in more_snippets:
                        key = (s["source"], s["heading"], s["snippet"])
                        if key not in seen_snips:
                            snippets.append(s)
                            seen_snips.add(key)
                            if len(snippets) >= 2:
                                break
                # Fallback if no error/summary terms matched: take top 2 non-result chunks.
                if not snippets:
                    fb_rows = conn.execute(
                        "SELECT source, heading, content FROM chunks "
                        "WHERE run_id = ? AND source IN ('stderr', 'stdout', 'git_diff') "
                        "ORDER BY CASE source WHEN 'stderr' THEN 0 WHEN 'stdout' THEN 1 ELSE 2 END, chunk_id ASC LIMIT 2",
                        (run_id,),
                    ).fetchall()
                    for r in fb_rows:
                        snippets.append(
                            {
                                "source": r["source"],
                                "heading": r["heading"],
                                "snippet": truncate_utf8(r["content"].strip(), max_snippet),
                            }
                        )

                script_abs = Path(__file__).resolve()
                folded_parts = [
                    header_block
                    + f"\n- folded: true (raw={raw_bytes} B, payload={direct_bytes} B > {replace_trigger} B, chunks={total_chunks})",
                    "## Structured Report\n" + result_pretty,
                ]
                if diag_block:
                    folded_parts.append(diag_block)
                if diff_stat:
                    folded_parts.append("## git diff --stat\n" + truncate_utf8(diff_stat, 1200))
                if snippets:
                    snip_lines = ["## Top Indexed Snippets (<= 800 B each)"]
                    for idx, sn in enumerate(snippets[:2], 1):
                        snip_lines.append(f"### [{idx}] {sn['source']} | {sn['heading']}\n{sn['snippet']}")
                    folded_parts.append("\n\n".join(snip_lines))
                state_flag = f" --state-dir {args.state_dir}" if args.state_dir else ""
                folded_parts.append(
                    "## Retrieve More Details (FTS5 BM25 Search)\n"
                    f'`python3 {script_abs}{state_flag} search --run {run_id} --q "<query>"`'
                )
                output_text = "\n\n".join(folded_parts) + "\n"

            returned_bytes = utf8_len(output_text)
            conn.execute(
                "UPDATE runs SET returned_bytes = ?, folded = ? WHERE run_id = ?",
                (returned_bytes, 1 if folded else 0, run_id),
            )
            conn.commit()

            # Auto-cleanup old runs (never removes git worktrees automatically).
            purge_runs(
                conn,
                state_dir=state_dir,
                days=int(cfg.get("retention_days", 14)),
                keep=int(cfg.get("max_retained_runs", 100)),
                remove_worktrees=False,
            )
        finally:
            conn.close()

        append_audit_log(
            state_dir,
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "run_id": run_id,
                "workdir": str(exec_workdir),
                "worktree_branch": worktree_branch,
                "provider": pf["provider"],
                "model": pf["model"],
                "thinking": thinking or "default",
                "status": final_status,
                "exit_code": exit_code,
                "duration_s": duration_s,
                "timed_out_reason": timed_out_reason,
                "last_error": sess_diag.get("last_error"),
                "folded": folded,
                "raw_bytes": raw_bytes,
                "returned_bytes": returned_bytes,
                "files_modified_count": len(parsed_result.get("files_modified", [])),
            },
        )

        sys.stdout.write(output_text)
        if final_status == "done":
            return 0
        if final_status == "blocked":
            return 2
        return 1


def cmd_search(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    state_dir = get_state_dir(cfg, args.state_dir)
    base_snippet_bytes = int(cfg.get("max_snippet_bytes", 800))

    conn = open_db(state_dir)
    try:
        row = conn.execute(
            "SELECT run_id, workdir, status, search_calls FROM runs WHERE run_id = ?",
            (args.run,),
        ).fetchone()
        if not row:
            print(f"SEARCH ERROR: run_id '{args.run}' not found in runs.db.", file=sys.stderr)
            return 1

        # Atomic progressive throttle increment.
        conn.execute("UPDATE runs SET search_calls = search_calls + 1 WHERE run_id = ?", (args.run,))
        conn.commit()
        call_num = int(row["search_calls"]) + 1

        if call_num >= 9:
            print(
                f"SEARCH THROTTLED (call {call_num} on run {args.run}): "
                "Further FTS5 searches are blocked on this run to protect context efficiency. "
                f"Inspect the modified files directly in {row['workdir']} (e.g. `git diff <file>` or read the file)."
            )
            return 3

        if call_num <= 3:
            max_results = 3
            snippet_limit = base_snippet_bytes
            tier_note = f"call {call_num}/8 (full tier: up to 3 snippets, {snippet_limit} B max)"
        else:
            max_results = 1
            snippet_limit = max(200, base_snippet_bytes // 2)
            tier_note = f"call {call_num}/8 (throttled tier: 1 snippet, {snippet_limit} B max; calls 9+ blocked)"

        hits = query_run_chunks(
            conn,
            run_id=args.run,
            raw_query=args.q,
            limit=max_results,
            max_snippet_bytes=snippet_limit,
            source_filter=args.source,
        )

        print(f"# FTS5 Search [{args.run}] — {tier_note}")
        print(f"- query: {args.q}")
        if args.source:
            print(f"- source: {args.source}")
        if not hits:
            print("\nNo matching indexed chunks found. Try broader keywords or inspect files directly.")
            return 0

        for idx, h in enumerate(hits, 1):
            print(f"\n## [{idx}] {h['source']} | {h['heading']} (bm25={h['rank']})")
            print(h["snippet"])
        return 0
    finally:
        conn.close()


def cmd_status(args: argparse.Namespace) -> int:
    """Show active and recent delegation runs with live heartbeat and session diagnostics."""
    cfg = load_config(Path(args.config))
    state_dir = get_state_dir(cfg, args.state_dir)
    conn = open_db(state_dir)
    try:
        if args.run:
            rows = conn.execute(
                "SELECT run_id, created_at, workdir, worktree_branch, provider, model, status, duration_s, "
                "result_json, diff_stat, usage_json, changed_symbols "
                "FROM runs WHERE run_id = ?",
                (args.run,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT run_id, created_at, workdir, worktree_branch, provider, model, status, duration_s, "
                "result_json, diff_stat, usage_json, changed_symbols "
                "FROM runs ORDER BY CASE status WHEN 'running' THEN 0 ELSE 1 END, created_at DESC LIMIT ?",
                (max(1, int(args.limit)),),
            ).fetchall()

        include_checkpoint = bool(getattr(args, "checkpoint", False) or args.run)
        items: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for r in rows:
            rid = r["run_id"]
            seen_ids.add(rid)
            rdir = state_dir / "runs" / rid
            hb: dict[str, Any] = {}
            st_path = rdir / "status.json"
            if st_path.is_file():
                with contextlib.suppress(Exception):
                    hb = json.loads(st_path.read_text(encoding="utf-8"))
            sess = summarize_session_jsonl(rdir / "session")
            workdir = Path(r["workdir"])
            status_val = r["status"]
            if status_val == "running" and not _run_is_alive(state_dir, rid, hb=hb, created_at=r["created_at"]):
                status_val = "orphan_dead_pid"
            item: dict[str, Any] = {
                "run_id": rid,
                "status": status_val,
                "provider_model": f"{r['provider']}/{r['model']}",
                "workdir": r["workdir"],
                "worktree_branch": r["worktree_branch"],
                "elapsed_s": hb.get("elapsed_s", r["duration_s"]),
                "idle_s": hb.get("idle_s"),
                "turns": sess["turns"],
                "tool_calls": sess["tool_calls"],
                "last_tool": sess["last_tool"],
                "last_error": sess["last_error"],
                "changed_files": list_git_changed_files(workdir)[:20] if workdir.is_dir() else [],
            }
            if include_checkpoint:
                res_obj: dict[str, Any] = {}
                if r["result_json"]:
                    with contextlib.suppress(Exception):
                        res_obj = json.loads(r["result_json"])
                usage_obj: Any = None
                if r["usage_json"]:
                    with contextlib.suppress(Exception):
                        usage_obj = json.loads(r["usage_json"])
                syms_obj: list[str] = []
                if r["changed_symbols"]:
                    with contextlib.suppress(Exception):
                        syms_obj = json.loads(r["changed_symbols"])
                item["tests_run"] = res_obj.get("tests_run", []) if isinstance(res_obj, dict) else []
                item["notes"] = res_obj.get("notes", []) if isinstance(res_obj, dict) else []
                item["changed_symbols"] = syms_obj
                item["diff_stat"] = r["diff_stat"] or ""
                item["usage"] = usage_obj
            items.append(item)

        # Also surface any disk-only orphaned runs not present in runs.db.
        if not args.run and (state_dir / "runs").is_dir():
            for p in sorted((state_dir / "runs").iterdir()):
                if not p.is_dir() or p.name in seen_ids:
                    continue
                sess = summarize_session_jsonl(p / "session")
                items.append(
                    {
                        "run_id": p.name,
                        "status": "orphan_disk_only",
                        "run_dir": str(p),
                        "turns": sess["turns"],
                        "last_tool": sess["last_tool"],
                        "last_error": sess["last_error"],
                    }
                )

        print(json.dumps({"runs": items}, indent=2, ensure_ascii=False))
        return 0
    finally:
        conn.close()


def cmd_purge(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    state_dir = get_state_dir(cfg, args.state_dir)
    conn = open_db(state_dir)
    try:
        explicit_mode = bool(args.run or args.all or args.orphans)
        summary = purge_runs(
            conn,
            state_dir=state_dir,
            days=args.days if args.days is not None else (None if explicit_mode else int(cfg.get("retention_days", 14))),
            keep=args.keep if args.keep is not None else (None if explicit_mode else int(cfg.get("max_retained_runs", 100))),
            run_id=args.run,
            purge_all=args.all,
            purge_orphans=args.orphans,
            remove_worktrees=args.remove_worktrees,
        )
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        conn.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="delegate.py",
        description="Compliant Antigravity -> Pi bounded delegation runner with FTS5 output folding.",
    )
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help="Path to config.json")
    parser.add_argument("--state-dir", default=None, help="Override local cache/state directory")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pf = sub.add_parser("preflight", help="Run compliance & readiness preflight checks without launching Pi.")
    p_pf.add_argument("--workdir", default=".", help="Working directory or repo root to scan")
    p_pf.add_argument("--provider", help="Override Pi provider (must be allowlisted)")
    p_pf.add_argument("--model", help="Override Pi model (must match allowlisted provider)")
    p_pf.add_argument("--skip-model-check", action="store_true", help="Skip `pi --list-models` catalog verification")
    p_pf.add_argument("--skip-auth-probe", action="store_true", help=argparse.SUPPRESS)
    p_pf.set_defaults(func=cmd_preflight)

    p_run = sub.add_parser("run", help="Run a bounded subtask in Pi with FTS5 indexing & 4 KB context fold.")
    p_run.add_argument("--workdir", help="Isolated working directory for Pi")
    p_run.add_argument("--repo", help="Git repository root (used with --worktree)")
    p_run.add_argument("--worktree", action="store_true", help="Create an isolated git worktree + branch for this run")
    p_run.add_argument("--worktree-dir", help="Custom path for the created git worktree")
    p_run.add_argument("--branch", help="Custom branch name for --worktree (default: pi-delegate/<run_id>)")
    p_run.add_argument("--base-ref", default="HEAD", help="Git ref to branch --worktree from (default: HEAD)")
    p_run.add_argument("--brief", help="Inline lean task brief text")
    p_run.add_argument("--brief-file", help="Path to file containing the lean task brief")
    p_run.add_argument("--provider", help="Override Pi provider (must be allowlisted)")
    p_run.add_argument("--model", help="Override Pi model (must match allowlisted provider)")
    p_run.add_argument("--thinking", choices=["off", "minimal", "low", "medium", "high", "xhigh", "max"], help="Optional Pi thinking level (default from config.json)")
    p_run.add_argument("--timeout", type=int, help="Wall-clock timeout in seconds (overrides config.json)")
    p_run.add_argument("--idle-timeout", type=int, help="Idle/stall timeout in seconds with no session/file activity (0 disables)")
    p_run.add_argument("--grace-seconds", type=int, help="One-time grace extension in seconds if active when wall-clock timeout hits")
    p_run.add_argument("--lock-wait", type=float, default=0.0, help="Seconds to wait if max_concurrency slots are busy")
    p_run.add_argument("--skip-model-check", action="store_true", help="Skip `pi --list-models` catalog verification")
    p_run.add_argument("--skip-auth-probe", action="store_true", help=argparse.SUPPRESS)
    p_run.set_defaults(func=cmd_run)

    p_status = sub.add_parser("status", help="Inspect active, recent, or orphaned delegation runs with live heartbeat & session diagnostics.")
    p_status.add_argument("--run", help="Inspect a specific run_id")
    p_status.add_argument("--limit", type=int, default=10, help="Max runs to show (default: 10)")
    p_status.add_argument("--checkpoint", action="store_true", help="Include lossless checkpoint fields (tests_run, notes, changed_symbols, diff_stat, usage)")
    p_status.set_defaults(func=cmd_status)

    p_search = sub.add_parser("search", help="BM25 FTS5 snippet search scoped to a delegation run_id.")
    p_search.add_argument("--run", required=True, help="Delegation run_id")
    p_search.add_argument("--q", required=True, help="Search query")
    p_search.add_argument("--source", choices=["result", "stdout", "stderr", "git_diff"], help="Optional source filter")
    p_search.set_defaults(func=cmd_search)

    p_purge = sub.add_parser("purge", help="Purge old, orphaned, or specific delegation runs from runs.db and .state/runs.")
    p_purge.add_argument("--days", type=int, help="Delete runs older than N days")
    p_purge.add_argument("--keep", type=int, help="Keep at most N most-recent runs")
    p_purge.add_argument("--run", help="Delete a specific run_id (including disk-only orphans)")
    p_purge.add_argument("--orphans", action="store_true", help="Delete disk-only runs/worktrees and dead-PID running rows")
    p_purge.add_argument("--all", action="store_true", help="Delete all indexed and disk-only runs")
    p_purge.add_argument("--remove-worktrees", action="store_true", help="Also remove associated git worktrees and pi-delegate/* branches")
    p_purge.set_defaults(func=cmd_purge)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
