#!/usr/bin/env python3
"""repostate: declarative, zero-dependency state-machine engine for repository workflows.

Python 3.11+ standard library only. Designed to run globally (on PATH) or
vendored as a single self-contained file (<repo>/repostate/repostate.py) in standalone,
public, or Windows repositories.

Commands:
  status [--json]                     Current state, trust level, required reads, allowed events
  next [--json]                       Allowed events from current state with live guard checks
  send EVENT [--arg k=v ...] [--json] Evaluate guards, execute actions, transition state
  approve --scope S --by WHO          Record an explicit, scoped human approval receipt
  trust [status|mark-web REPO|mark-outside|reset]
                                      Inspect or update the orthogonal IFC session trust state
  handoff [add|list|resolve]          Manage repo-local outbound cross-cluster handoff records
  bridge status [--cluster C] [--json] Compute live cross-cluster handoff and drift state
  guard pre-commit [--strict-receipt] Enforce attribution, privacy, trust, and checks/receipt
  guard pre-edit --path FILE          Enforce IFC trust, worktree policy, and workflow entry before editing
  guard pre-read --path FILE          Enforce IFC trust and record private-store reads before reading
  guard pre-web [--target-repo REPO]  Enforce private-read tripwire and auto-mark web_tainted before web access
  prompt-route --text TEXT            Evaluate deterministic repo/skill routing hints for a prompt
  hook HARNESS EVENT                  Stdin/stdout harness hook adapter (antigravity|claude|codex|pi)
  land [--pause REASON | --abort]     Clean teardown or durable pause handoff
  verify [--write-snapshot]           Validate schema, reachability, guards, workflows, and snapshots
  diagram                             Emit a Mermaid stateDiagram-v2 from the resolved machine
  vendor --into DIR --cluster C       Vendor pinned repostate.py + cluster.json into a standalone repo
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from collections import deque
from collections.abc import Iterator
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Callable

ENGINE_VERSION = "1.9.4"
IS_WINDOWS = os.name == "nt"

PRIVACY_LEVELS = ("general", "personal", "private")
VISIBILITY_LEVELS = ("public", "private")
TRUST_LEVELS = ("trusted", "web_tainted", "outside_tainted")
CONVERSATION_ENV_KEYS = (
    "ANTIGRAVITY_CONVERSATION_ID",
    "AGY_CONVERSATION_ID",
    "CLAUDE_SESSION_ID",
    "CODEX_THREAD_ID",
    "CODEX_SESSION_ID",
    "PI_SESSION_ID",
)
REX_ENV_KEYS = ("REX_BLOCK", "REX_PANE_ID", "REX_SESSION_ID")
TERMINAL_ENV_KEYS = (
    *REX_ENV_KEYS,
    "TMUX_PANE",
    "TERM_SESSION_ID",
    "KITTY_WINDOW_ID",
    "WEZTERM_PANE",
    "WT_SESSION",
    "WINDOWID",
)
SESSION_ENV_KEYS = CONVERSATION_ENV_KEYS + TERMINAL_ENV_KEYS
AGENT_SESSION_ENV_KEYS = (
    "ANTIGRAVITY_CONVERSATION_ID",
    "ANTIGRAVITY_AGENT",
    "AGY_CONVERSATION_ID",
    "CLAUDE_SESSION_ID",
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDE_CODE_SSE_PORT",
    "CODEX_THREAD_ID",
    "CODEX_SESSION_ID",
    "CODEX_SANDBOX",
    "CODEX_TOOL_CALL_ID",
    "PI_SESSION_ID",
)
DEFAULT_SESSION_TTL_HOURS = 24

ATTRIBUTION_RE = re.compile(
    r"^\s*co-authored-by:.*(claude|codex|anthropic|openai|copilot|gemini|gpt)"
    r"|generated (with|by) \[?(claude|codex|chatgpt|copilot|gemini)"
    + r"|noreply" + r"@anthropic\.com"
    + r"|claude\.ai" + r"/code/session",
    re.IGNORECASE | re.MULTILINE,
)

DEFAULT_SESSION_DIR = Path.home() / ".local" / "state" / "repostate"


class RepostateError(Exception):
    """Structured operational or guard refusal error with an explicit exit code."""

    def __init__(self, message: str, exit_code: int = 1):
        super().__init__(message)
        self.exit_code = exit_code


# ------------------------------------------------------------------ time & IO


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def read_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RepostateError(f"Missing JSON file: {path}") from exc
    except json.JSONDecodeError as exc:
        raise RepostateError(f"Invalid JSON in {path}: {exc}") from exc


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=False) + "\n")


# ------------------------------------------------------------------ git helpers


def run_git(repo: Path, *args: str, check: bool = False) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        detail = (proc.stdout + proc.stderr).strip()
        raise RepostateError(f"git {' '.join(args)} failed: {detail}")
    return proc


def find_repo_root(start: Path | None = None) -> Path:
    base = (start or Path.cwd()).resolve()
    proc = run_git(base, "rev-parse", "--show-toplevel")
    if proc.returncode == 0 and proc.stdout.strip():
        return Path(proc.stdout.strip()).resolve()
    for candidate in (base, *base.parents):
        if (candidate / "repostate" / "machine.json").is_file():
            return candidate
    raise RepostateError(f"Could not find a Git repository or repostate/machine.json from {base}")


def is_linked_worktree(repo: Path) -> bool:
    git_dir = run_git(repo, "rev-parse", "--path-format=absolute", "--git-dir")
    common_dir = run_git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir")
    if git_dir.returncode != 0 or common_dir.returncode != 0:
        return False
    return Path(git_dir.stdout.strip()).resolve() != Path(common_dir.stdout.strip()).resolve()


def current_branch(repo: Path) -> str:
    proc = run_git(repo, "symbolic-ref", "--quiet", "--short", "HEAD")
    return proc.stdout.strip() if proc.returncode == 0 else ""


def current_head_sha(repo: Path) -> str:
    proc = run_git(repo, "rev-parse", "--verify", "HEAD")
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def staged_tree_sha(repo: Path) -> str:
    proc = run_git(repo, "write-tree")
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def worktree_status_lines(repo: Path) -> list[str]:
    proc = run_git(repo, "status", "--porcelain")
    if proc.returncode != 0:
        return []
    return [line for line in proc.stdout.splitlines() if line.strip()]


# ------------------------------------------------------------------ machine loading & inheritance


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def find_cluster_file(repo: Path, cluster_name: str, clusters_dir: Path | None = None) -> Path:
    candidates: list[Path] = []
    if clusters_dir:
        candidates.append(clusters_dir / f"{cluster_name}.json")
    env_dir = os.environ.get("REPOSTATE_CLUSTERS_DIR")
    if env_dir:
        candidates.append(Path(env_dir) / f"{cluster_name}.json")
    # Local repo override or vendored cluster file
    candidates.append(repo / "repostate" / "clusters" / f"{cluster_name}.json")
    candidates.append(repo / "repostate" / "cluster.json")
    # Adjacent to this script (tools/repostate.py -> repostate/clusters/)
    script_root = Path(__file__).resolve().parent.parent
    candidates.append(script_root / "repostate" / "clusters" / f"{cluster_name}.json")
    # Optional explicit home directory override
    repostate_home = os.environ.get("REPOSTATE_HOME")
    if repostate_home:
        candidates.append(Path(repostate_home) / "repostate" / "clusters" / f"{cluster_name}.json")
    for path in candidates:
        if path.is_file():
            return path
    raise RepostateError(
        f"Cluster machine '{cluster_name}' not found. Searched: "
        + ", ".join(str(p) for p in candidates)
    )


def load_machine(
    repo: Path,
    clusters_dir: Path | None = None,
    workflow: str | None = None,
) -> dict[str, Any]:
    machine_path = repo / "repostate" / "machine.json"
    raw = read_json(machine_path)
    extends = raw.get("extends")
    if extends:
        if not isinstance(extends, str) or not extends.startswith("cluster:"):
            raise RepostateError(f"Unsupported extends format '{extends}'; expected 'cluster:<name>'")
        cluster_name = extends.split(":", 1)[1].split("@", 1)[0]
        base = read_json(find_cluster_file(repo, cluster_name, clusters_dir=clusters_dir))
        merged = deep_merge(base, {k: v for k, v in raw.items() if k != "extends"})
        merged["extends"] = extends
    else:
        merged = raw
    merged.setdefault("policy", {})
    merged.setdefault("guards", {})
    merged.setdefault("states", {})
    merged.setdefault("repo", repo.name)
    merged.setdefault("cluster", merged.get("cluster", "standalone"))

    if workflow:
        wf_path = repo / "repostate" / "workflows" / f"{workflow}.json"
        wf_raw = read_json(wf_path)
        wf_merged = copy.deepcopy(wf_raw)
        wf_merged["repo"] = merged["repo"]
        wf_merged["cluster"] = merged["cluster"]
        wf_merged["workflow"] = workflow
        wf_merged["policy"] = deep_merge(merged["policy"], wf_raw.get("policy") or {})
        wf_merged["guards"] = deep_merge(merged["guards"], wf_raw.get("guards") or {})
        wf_merged.setdefault("states", {})
        return wf_merged

    return merged


def list_workflows(repo: Path) -> list[str]:
    wf_dir = repo / "repostate" / "workflows"
    if not wf_dir.is_dir():
        return []
    return sorted(p.stem for p in wf_dir.glob("*.json"))


# ------------------------------------------------------------------ statechart resolution


def flatten_states(states: dict[str, Any], prefix: str = "") -> dict[str, dict[str, Any]]:
    """Flatten nested state definitions into dot-separated state IDs."""
    result: dict[str, dict[str, Any]] = {}
    for name, node in states.items():
        if not isinstance(node, dict):
            raise RepostateError(f"State '{prefix}{name}' must be an object")
        full = f"{prefix}.{name}" if prefix else name
        result[full] = node
        children = node.get("states")
        if isinstance(children, dict):
            result.update(flatten_states(children, full))
    return result


def is_leaf_state(flat: dict[str, dict[str, Any]], state_id: str) -> bool:
    node = flat[state_id]
    return not bool(node.get("states"))


def resolve_initial_state(flat: dict[str, dict[str, Any]], state_id: str) -> str:
    """Descend into compound states via their `initial` child until reaching a leaf."""
    seen: set[str] = set()
    cur = state_id
    while cur in flat and flat[cur].get("states"):
        if cur in seen:
            raise RepostateError(f"Cycle in initial state resolution at '{cur}'")
        seen.add(cur)
        child = flat[cur].get("initial")
        if not child:
            raise RepostateError(f"Compound state '{cur}' is missing an 'initial' child")
        nxt = f"{cur}.{child}" if f"{cur}.{child}" in flat else child
        if nxt not in flat:
            raise RepostateError(f"Compound state '{cur}' initial '{child}' does not exist")
        cur = nxt
    return cur


def state_ancestry(state_id: str) -> list[str]:
    """Return [state_id, parent, grandparent, ...] from most-specific to root."""
    parts = state_id.split(".")
    return [".".join(parts[:i]) for i in range(len(parts), 0, -1)]


def normalize_rule(rule: Any) -> list[dict[str, Any]]:
    if isinstance(rule, str):
        return [{"target": rule}]
    if isinstance(rule, dict):
        return [rule]
    if isinstance(rule, list):
        return rule
    raise RepostateError(f"Invalid transition rule: {rule!r}")


def effective_events(flat: dict[str, dict[str, Any]], state_id: str) -> dict[str, list[dict[str, Any]]]:
    """Return all events accepted in `state_id`, with child transitions taking precedence over parent."""
    events: dict[str, list[dict[str, Any]]] = {}
    for anc in reversed(state_ancestry(state_id)):
        node = flat.get(anc, {})
        for event, rule in (node.get("on") or {}).items():
            events[event] = normalize_rule(rule)
    return events


def effective_reads(flat: dict[str, dict[str, Any]], state_id: str) -> list[str]:
    reads: list[str] = []
    for anc in reversed(state_ancestry(state_id)):
        for path in flat.get(anc, {}).get("read") or []:
            if path not in reads:
                reads.append(path)
    return reads


# ------------------------------------------------------------------ orthogonal IFC trust state


_hook_conversation: ContextVar[str | None] = ContextVar("hook_conversation", default=None)


def resolve_session_id() -> str:
    """Derive a session ID scoped to the active harness or terminal pane."""
    explicit = os.environ.get("REPOSTATE_SESSION_ID")
    if explicit:
        return explicit
    if native := _hook_conversation.get():
        return native
    # Hook payloads already use the native conversation ID verbatim.
    for key in CONVERSATION_ENV_KEYS:
        if value := os.environ.get(key):
            return value
    for key in TERMINAL_ENV_KEYS:
        val = os.environ.get(key)
        if val:
            return f"{key.lower()}-{val}"
    try:
        if sys.stdin.isatty() and hasattr(os, "ttyname"):  # no ttyname on Windows
            tty = os.ttyname(0)
            return f"tty-{Path(tty).name}"
    except OSError:
        pass
    return f"ppid-{os.getppid()}"


def session_file_path(session_id: str | None = None) -> Path:
    explicit = os.environ.get("REPOSTATE_SESSION_FILE")
    if explicit:
        return Path(explicit)
    session_id = session_id or resolve_session_id()
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", session_id)
    base = Path(os.environ.get("REPOSTATE_SESSION_DIR", str(DEFAULT_SESSION_DIR)))
    return base / f"{safe}.json"


def _session_expired(updated_at: str | None) -> bool:
    if not updated_at:
        return False
    ttl_hours = float(os.environ.get("REPOSTATE_SESSION_TTL_HOURS", str(DEFAULT_SESSION_TTL_HOURS)))
    if ttl_hours <= 0:
        return False
    try:
        ts = dt.datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    age = (dt.datetime.now(dt.timezone.utc) - ts).total_seconds()
    return age > ttl_hours * 3600


def legacy_session_records(session_id: str) -> Iterator[tuple[str, str, dict]]:
    """Read only exact old CLI names. Unowned v1 Rex records age out in place."""
    if os.environ.get("REPOSTATE_SESSION_FILE"):
        return
    aliases = [f"{key.lower()}-{session_id}" for key in CONVERSATION_ENV_KEYS]
    # The old CLI checked Rex before native identity. Plain terminal sessions
    # keep their own files. Explicit worker identities do not inherit a pane.
    pane = None
    if _hook_conversation.get() == session_id or any(os.environ.get(key) == session_id for key in CONVERSATION_ENV_KEYS):
        pane = next((f"{key.lower()}-{os.environ[key]}" for key in REX_ENV_KEYS if os.environ.get(key)), None)
        if pane:
            aliases.append(pane)
    for alias in aliases:
        path = session_file_path(alias)
        if not path.is_file() or path == session_file_path(session_id):
            continue
        record = read_json(path)
        if _session_expired(record.get("updated_at")) or (alias == pane and record.get("version", 1) >= 2):
            continue
        digest = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
        yield alias, digest, record


def inherit_trust(state: dict, previous: dict) -> None:
    """Retain restrictions from both sides of a previously split identity."""
    levels = (state["integrity"], previous.get("integrity", "trusted"))
    if any(level not in TRUST_LEVELS for level in levels):
        raise RepostateError("Unrecognized legacy trust level.", exit_code=2)
    for field in ("shared_context", "profile"):
        value = previous.get(field)
        if value and state.get(field) not in (None, value):
            raise RepostateError(f"Conflicting active trust records for {field}.", exit_code=2)
        if value:
            state[field] = value
    if levels == ("web_tainted", "web_tainted"):
        if state.get("allowed_target_repo") != previous.get("allowed_target_repo"):
            raise RepostateError("Conflicting active web pins for this conversation.", exit_code=2)
        if state.get("allowed_target_cluster") != previous.get("allowed_target_cluster"):
            state["allowed_target_cluster"] = None
    elif levels == ("trusted", "web_tainted"):
        for field in ("allowed_target_repo", "allowed_target_cluster"):
            state[field] = previous.get(field)
    state["integrity"] = max(levels, key=TRUST_LEVELS.index)
    for field in ("private_read", "recall_untrusted"):
        state[field] = bool(state.get(field) or previous.get(field))
    for source in previous.get("private_read_sources") or []:
        if source not in state["private_read_sources"]:
            state["private_read_sources"].append(source)


def load_trust_state() -> dict[str, Any]:
    session_id = resolve_session_id()
    path = session_file_path(session_id)
    fresh = {
        "version": 2,
        "session_id": session_id,
        "integrity": "trusted",
        "allowed_target_repo": None,
        "allowed_target_cluster": None,
        "recall_untrusted": False,
        "private_read": False,
        "private_read_sources": [],
        "updated_at": utc_now(),
    }
    data = read_json(path) if path.is_file() else fresh
    if _session_expired(data.get("updated_at")):
        data = fresh
    data = {**fresh, **data}
    acknowledged = data.get("legacy_reset", {})
    for alias, digest, record in legacy_session_records(session_id):
        if acknowledged.get(alias) != digest:
            inherit_trust(data, record)
    return data


def restricted_recall() -> bool:
    """Select readable stores before searching any private paths or returning metadata."""
    if os.environ.get("REPOSTATE_PROFILE") == "web":
        return True
    try:
        trust = load_trust_state()
        return trust.get("integrity") != "trusted" or bool(trust.get("shared_context"))
    except (OSError, ValueError, AttributeError, RepostateError):
        return True


def save_trust_state(trust: dict[str, Any]) -> None:
    trust.setdefault("version", 2)
    trust["session_id"] = resolve_session_id()
    trust["updated_at"] = utc_now()
    write_json(session_file_path(), trust)


def _norm_rel_path(rel_path: str | Path) -> str:
    raw = str(rel_path).replace("\\", "/").strip()
    while raw.startswith("./"):
        raw = raw[2:]
    return raw.strip("/")


def _path_matches_prefix(rel_path: str, prefix: str) -> bool:
    rel = _norm_rel_path(rel_path)
    p = _norm_rel_path(prefix)
    for suffix in ("/**", "/*"):
        if p.endswith(suffix):
            p = p[: -len(suffix)].strip("/")
    if not p:
        return True
    return rel == p or rel.startswith(p + "/")


def resolve_path_privacy(machine: dict[str, Any], rel_path: str | None) -> tuple[str, bool]:
    """Return (privacy_level, matched_explicit_override) using longest-prefix policy.path_privacy."""
    policy = machine.get("policy") or {}
    default_privacy = str(policy.get("privacy", "private"))
    if not rel_path:
        return default_privacy, False
    path_map = policy.get("path_privacy")
    if not isinstance(path_map, dict) or not path_map:
        return default_privacy, False
    rel = _norm_rel_path(rel_path)
    best_len = -1
    best_level: str | None = None
    for prefix, level in path_map.items():
        if not isinstance(prefix, str) or not isinstance(level, str):
            continue
        if _path_matches_prefix(rel, prefix):
            plen = len(_norm_rel_path(prefix).removesuffix("/**").removesuffix("/*").strip("/"))
            if plen > best_len:
                best_len = plen
                best_level = level
    if best_level is not None:
        return best_level, True
    return default_privacy, False


def check_ifc_access(
    machine: dict[str, Any],
    trust: dict[str, Any],
    write: bool = False,
    rel_path: str | None = None,
) -> tuple[bool, str]:
    """Evaluate FIDES-style Confidentiality x Integrity lattice (repo- and path-level)."""
    integrity = trust.get("integrity", "trusted")
    privacy, explicit_path_privacy = resolve_path_privacy(machine, rel_path)
    repo_name = machine.get("repo", "")
    allowed_target = trust.get("allowed_target_repo")
    target_desc = f"'{repo_name}:{_norm_rel_path(rel_path)}'" if rel_path else f"'{repo_name}'"

    if integrity == "trusted":
        return True, "trusted session"

    if integrity == "web_tainted":
        if privacy in ("general", "personal"):
            return True, f"web_tainted: {privacy} store allowed"
        # An explicit private path_privacy tier inside a mixed-tier repo stays blocked even if repo == allowed_target.
        if allowed_target and repo_name == allowed_target and not explicit_path_privacy:
            return True, f"web_tainted: pinned target repo '{repo_name}' allowed"
        allowed_cluster = trust.get("allowed_target_cluster")
        repo_cluster = machine.get("cluster")
        if allowed_cluster and repo_cluster == allowed_cluster and not explicit_path_privacy:
            return True, f"web_tainted: pinned target cluster '{allowed_cluster}' allowed"
        return (
            False,
            f"Blocked by IFC trust policy (Rule 10): session is web_tainted (pinned target: "
            f"{allowed_target or 'none'}) and cannot access private target {target_desc}.",
        )

    if integrity == "outside_tainted":
        if write:
            return (
                False,
                f"Blocked by IFC trust policy: session is outside_tainted and cannot write to {target_desc}. "
                "Propose changes instead.",
            )
        if privacy == "private":
            return (
                False,
                f"Blocked by IFC trust policy: session is outside_tainted and cannot read private target {target_desc}.",
            )
        return True, f"outside_tainted: read-only access to {privacy} store"

    return False, f"Unknown session integrity level: {integrity}"


# ------------------------------------------------------------------ runtime state & receipts


def runtime_dir(repo: Path) -> Path:
    return repo / "repostate" / ".runtime"


def runtime_state_path(repo: Path, workflow: str | None = None) -> Path:
    if workflow:
        safe = re.sub(r"[^a-zA-Z0-9._-]", "_", workflow)
        return runtime_dir(repo) / "workflows" / f"{safe}.json"
    return runtime_dir(repo) / "state.json"


def _non_runtime_status_lines(repo: Path) -> list[str]:
    return [
        line
        for line in worktree_status_lines(repo)
        if not line[3:].strip().startswith("repostate/.runtime")
    ]


def _is_stale_main_state(repo: Path, data: dict[str, Any]) -> bool:
    """Detect main lifecycle state left behind after plain git commits or external syncs."""
    cur = str(data.get("state") or "")
    if not cur or cur == "unstarted" or cur == "paused" or cur.startswith("awaiting_") or cur == "release_log_pending":
        return False
    recorded_head = data.get("head_sha")
    head_moved = False
    if isinstance(recorded_head, str) and recorded_head:
        live_head = current_head_sha(repo)
        head_moved = bool(live_head and live_head != recorded_head)
    dirty_lines = _non_runtime_status_lines(repo)
    if cur == "verified" or cur.startswith("verified."):
        has_staged = bool(run_git(repo, "diff", "--cached", "--name-only").stdout.strip())
        if not has_staged and (head_moved or not dirty_lines):
            return True
        return False
    if head_moved and not dirty_lines:
        return True
    return False


def load_runtime_state(repo: Path, machine: dict[str, Any], workflow: str | None = None) -> dict[str, Any]:
    wf = workflow or machine.get("workflow")
    path = runtime_state_path(repo, workflow=wf)
    flat = flatten_states(machine["states"])
    initial = resolve_initial_state(flat, machine["initial"])
    fresh = {
        "version": 1,
        "repo": machine["repo"],
        "cluster": machine["cluster"],
        "workflow": wf,
        "state": initial,
        "context": {},
        "worktree": str(repo),
        "head_sha": current_head_sha(repo) if not wf else "",
        "updated_at": utc_now(),
    }
    if not path.is_file():
        return fresh
    data = read_json(path)
    if data.get("state") not in flat:
        data["context"] = dict(data.get("context") or {})
        data["context"]["recovered_from_unknown_state"] = data.get("state")
        data["state"] = initial
    elif not wf and _is_stale_main_state(repo, data):
        return fresh
    return data


def save_runtime_state(repo: Path, state_data: dict[str, Any], workflow: str | None = None) -> None:
    wf = workflow or state_data.get("workflow")
    if not wf:
        state_data["head_sha"] = current_head_sha(repo)
    state_data["updated_at"] = utc_now()
    write_json(runtime_state_path(repo, workflow=wf), state_data)


def load_receipts(repo: Path) -> dict[str, Any]:
    path = runtime_dir(repo) / "receipts.json"
    if not path.is_file():
        return {"checks": {}, "approvals": {}}
    return read_json(path)


def save_receipts(repo: Path, receipts: dict[str, Any]) -> None:
    write_json(runtime_dir(repo) / "receipts.json", receipts)


# ------------------------------------------------------------------ guards & actions registry


class EvalContext:
    def __init__(
        self,
        repo: Path,
        machine: dict[str, Any],
        runtime: dict[str, Any],
        trust: dict[str, Any],
        args: dict[str, str],
        dry_run: bool = False,
    ):
        self.repo = repo
        self.machine = machine
        self.runtime = runtime
        self.trust = trust
        self.args = args
        self.dry_run = dry_run
        self.notes: list[str] = []


GuardFn = Callable[[EvalContext], tuple[bool, str]]
ActionFn = Callable[[EvalContext], str]


def guard_always(ctx: EvalContext) -> tuple[bool, str]:
    return True, "always"


def guard_git_clean(ctx: EvalContext) -> tuple[bool, str]:
    lines = worktree_status_lines(ctx.repo)
    if lines:
        return False, f"working tree has {len(lines)} dirty path(s)"
    return True, "working tree clean"


def guard_has_staged_changes(ctx: EvalContext) -> tuple[bool, str]:
    proc = run_git(ctx.repo, "diff", "--cached", "--quiet")
    if proc.returncode == 0:
        return False, "no staged changes (stage intended files first)"
    return True, "staged changes present"


def guard_git_in_worktree(ctx: EvalContext) -> tuple[bool, str]:
    if not ctx.machine.get("policy", {}).get("worktree_required", False):
        return True, "worktree not required by repo policy"
    if is_linked_worktree(ctx.repo):
        return True, "running inside a linked git worktree"
    return (
        False,
        "core repo policy requires a linked git worktree (keep main checkout clean)",
    )


def guard_git_on_main(ctx: EvalContext) -> tuple[bool, str]:
    default_branch = ctx.machine.get("policy", {}).get("default_branch", "main")
    branch = current_branch(ctx.repo)
    if branch == default_branch:
        return True, f"on {default_branch}"
    return False, f"current branch is '{branch or 'DETACHED'}', expected '{default_branch}'"


def guard_git_can_ff_only(ctx: EvalContext) -> tuple[bool, str]:
    branch = current_branch(ctx.repo)
    if not branch:
        return False, "detached HEAD; checkout a named branch first"
    upstream = run_git(ctx.repo, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
    if upstream.returncode != 0 or not upstream.stdout.strip():
        if is_linked_worktree(ctx.repo):
            return True, f"worktree branch '{branch}' (local topic branch)"
        if ctx.machine.get("policy", {}).get("allow_no_upstream", False):
            return True, f"branch '{branch}' has no upstream (allowed by policy)"
        return False, f"branch '{branch}' has no upstream tracking branch"
    counts = run_git(ctx.repo, "rev-list", "--left-right", "--count", "HEAD...@{u}")
    if counts.returncode != 0:
        return False, "could not compare HEAD against upstream"
    ahead, behind = (int(x) for x in counts.stdout.split())
    if ahead > 0 and behind > 0:
        return False, f"branch diverged ({ahead} ahead, {behind} behind upstream)"
    return True, f"fast-forward safe ({ahead} ahead, {behind} behind)"


def guard_context_map_exists(ctx: EvalContext) -> tuple[bool, str]:
    path = ctx.repo / "repostate" / "context-map.md"
    if path.is_file() and path.read_text(encoding="utf-8").strip():
        return True, "repostate/context-map.md present"
    return False, "missing or empty repostate/context-map.md"


def guard_no_attribution_in_staged(ctx: EvalContext) -> tuple[bool, str]:
    if not ctx.machine.get("policy", {}).get("attribution_scan", True):
        return True, "attribution scan disabled"
    diff = run_git(ctx.repo, "diff", "--cached", "--unified=0", "--", ".", ":!repostate/machine.json")
    if diff.returncode != 0:
        return False, "failed to read staged diff"
    added = "\n".join(
        line[1:] for line in diff.stdout.splitlines() if line.startswith("+") and not line.startswith("+++")
    )
    match = ATTRIBUTION_RE.search(added)
    if match:
        return False, f"forbidden agent attribution marker in staged diff: '{match.group(0).strip()}'"
    return True, "no attribution markers in staged diff"


def guard_no_attribution_in_message(ctx: EvalContext) -> tuple[bool, str]:
    msg = ctx.args.get("message", "")
    if not msg.strip():
        if ctx.dry_run:
            return True, "commit message checked on send"
        return False, "missing --arg message=<commit message>"
    match = ATTRIBUTION_RE.search(msg)
    if match:
        return False, f"forbidden agent attribution marker in commit message: '{match.group(0).strip()}'"
    return True, "commit message attribution-free"


def guard_public_privacy_ok(ctx: EvalContext) -> tuple[bool, str]:
    if ctx.machine.get("policy", {}).get("visibility") != "public":
        return True, "repo is private"
    patterns = ctx.machine.get("guards", {}).get("forbidden_public_patterns") or []
    if not patterns:
        return True, "no forbidden public patterns configured"
    diff = run_git(ctx.repo, "diff", "--cached", "--unified=0", "--", ".", ":!repostate/machine.json")
    added = "\n".join(
        line[1:] for line in diff.stdout.splitlines() if line.startswith("+") and not line.startswith("+++")
    )
    for pat in patterns:
        if re.search(pat, added, re.IGNORECASE):
            return False, f"public-repo privacy violation matched pattern: {pat}"
    return True, "public privacy scan clean"


GIT_HOOK_ENV_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_PREFIX",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)


def _check_env_for_command(cmd: str) -> dict[str, str]:
    """Sanitize Git hook env vars so test suites creating temp repos do not inherit parent GIT_DIR."""
    env = dict(os.environ)
    keep_index = "--cached" in cmd
    for key in GIT_HOOK_ENV_VARS:
        if keep_index and key == "GIT_INDEX_FILE":
            continue
        env.pop(key, None)
    if IS_WINDOWS:
        env.setdefault("MSYS", "winsymlinks:nativestrict")  # Git bash `ln -s` makes real links
    return env


def git_bash() -> str | None:
    """Git for Windows' bash.exe next to git.exe (never WSL's System32 bash); None elsewhere."""
    if not IS_WINDOWS:
        return None
    git_exe = shutil.which("git")
    if not git_exe:
        return None
    for parent in list(Path(git_exe).resolve().parents)[:3]:
        candidate = parent / "bin" / "bash.exe"
        if candidate.is_file():
            return str(candidate)
    return None


def shell_run_args(cmd: str) -> tuple[list[str] | str, bool]:
    """Check commands are POSIX shell lines; on Windows they run under Git bash, not cmd.exe."""
    bash = git_bash()
    if bash:
        return [bash, "-c", cmd], False
    return cmd, True


def _staged_paths(repo: Path) -> list[str]:
    proc = run_git(repo, "diff", "--cached", "--name-only")
    if proc.returncode != 0:
        return []
    return [_norm_rel_path(line) for line in proc.stdout.splitlines() if line.strip()]


def _resolve_checks_for_staged(repo: Path, machine: dict[str, Any]) -> list[str]:
    """Resolve check commands for staged paths using optional guards.path_checks, falling back to guards.checks."""
    guards_cfg = machine.get("guards") or {}
    default_checks = [c for c in (guards_cfg.get("checks") or []) if isinstance(c, str) and c.strip()]
    path_rules = guards_cfg.get("path_checks") or []
    if not isinstance(path_rules, list) or not path_rules:
        return default_checks
    staged = _staged_paths(repo)
    if not staged:
        return default_checks
    selected: list[str] = []
    need_default = False
    for sp in staged:
        matched_any = False
        for rule in path_rules:
            if not isinstance(rule, dict):
                continue
            prefixes = rule.get("paths") or []
            if any(isinstance(p, str) and _path_matches_prefix(sp, p) for p in prefixes):
                matched_any = True
                for cmd in rule.get("checks") or []:
                    if isinstance(cmd, str) and cmd.strip() and cmd not in selected:
                        selected.append(cmd)
        if not matched_any:
            need_default = True
    if need_default:
        for cmd in default_checks:
            if cmd not in selected:
                selected.append(cmd)
    return selected


def guard_no_forbidden_symlinks(ctx: EvalContext) -> tuple[bool, str]:
    """Block symlinks inside directories declared in guards.forbid_symlinks_under (e.g. sandbox bind mounts)."""
    forbid_dirs = (ctx.machine.get("guards") or {}).get("forbid_symlinks_under") or []
    if not isinstance(forbid_dirs, list) or not forbid_dirs:
        return True, "no forbidden symlink directories configured"
    for raw_dir in forbid_dirs:
        if not isinstance(raw_dir, str) or not raw_dir.strip():
            continue
        rel_dir = _norm_rel_path(raw_dir)
        base = ctx.repo / rel_dir
        if base.is_symlink():
            return False, f"forbidden symlink at '{rel_dir}'"
        if base.is_dir():
            for walk_root, dirnames, filenames in os.walk(base, followlinks=False):
                root_p = Path(walk_root)
                for entry in (*dirnames, *filenames):
                    p = root_p / entry
                    if p.is_symlink():
                        rel = _norm_rel_path(p.relative_to(ctx.repo))
                        return False, f"forbidden symlink inside '{rel_dir}': {rel}"
    # Also scan staged index mode 120000 in case a symlink is staged without existing on disk
    ls_proc = run_git(ctx.repo, "ls-files", "-s")
    if ls_proc.returncode == 0:
        for line in ls_proc.stdout.splitlines():
            parts = line.split(None, 3)
            if len(parts) == 4 and parts[0] == "120000":
                sp = _norm_rel_path(parts[3])
                for raw_dir in forbid_dirs:
                    if isinstance(raw_dir, str) and _path_matches_prefix(sp, raw_dir):
                        return False, f"forbidden staged symlink inside '{_norm_rel_path(raw_dir)}': {sp}"
    return True, "no forbidden symlinks"


def guard_run_checks_and_record_receipt(ctx: EvalContext) -> tuple[bool, str]:
    checks = _resolve_checks_for_staged(ctx.repo, ctx.machine)
    if ctx.dry_run:
        return True, f"would run {len(checks)} check command(s)"
    results: list[dict[str, Any]] = []
    for cmd in checks:
        run_args, use_shell = shell_run_args(cmd)
        proc = subprocess.run(
            run_args,
            cwd=ctx.repo,
            env=_check_env_for_command(cmd),
            shell=use_shell,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        results.append({"command": cmd, "returncode": proc.returncode})
        if proc.returncode != 0:
            detail = (proc.stdout + proc.stderr).strip().splitlines()
            tail = " | ".join(detail[-4:]) if detail else "no output"
            return False, f"check failed ({cmd}): {tail}"
    tree = staged_tree_sha(ctx.repo)
    receipts = load_receipts(ctx.repo)
    receipts.setdefault("checks", {})[tree or "working"] = {
        "passed": True,
        "tree_sha": tree,
        "commands": results,
        "recorded_at": utc_now(),
    }
    save_receipts(ctx.repo, receipts)
    return True, f"all {len(checks)} check(s) passed; receipt bound to tree {tree[:12] or 'working'}"


def guard_staged_matches_check_receipt(ctx: EvalContext) -> tuple[bool, str]:
    tree = staged_tree_sha(ctx.repo)
    if not tree:
        return False, "could not compute git write-tree SHA"
    receipts = load_receipts(ctx.repo)
    entry = (receipts.get("checks") or {}).get(tree)
    if entry and entry.get("passed"):
        return True, f"verified check receipt matches staged tree {tree[:12]}"
    return (
        False,
        f"no passing check receipt for staged tree {tree[:12]}; run 'repostate send CHECK' after staging",
    )


APPROVAL_TTL_HOURS = 24


def _approval_expired(recorded_at: str | None) -> bool:
    if not recorded_at:
        return True
    try:
        ts = dt.datetime.fromisoformat(recorded_at.replace("Z", "+00:00"))
    except ValueError:
        return True
    age = (dt.datetime.now(dt.timezone.utc) - ts).total_seconds()
    return age < 0 or age > APPROVAL_TTL_HOURS * 3600


def guard_has_approval_receipt(ctx: EvalContext) -> tuple[bool, str]:
    scope = ctx.args.get("scope") or ctx.machine.get("guards", {}).get("default_approval_scope", "push")
    receipts = load_receipts(ctx.repo)
    entry = (receipts.get("approvals") or {}).get(scope)
    if not entry:
        return (
            False,
            f"missing human approval receipt for scope '{scope}'; obtain approval and run "
            f"'repostate approve --scope {scope} --by <name>'",
        )
    if _approval_expired(entry.get("recorded_at")):
        return (
            False,
            f"approval receipt for '{scope}' expired (>{APPROVAL_TTL_HOURS}h old); re-approve for current state",
        )
    want_head = entry.get("head_sha")
    if want_head and want_head != current_head_sha(ctx.repo):
        return (
            False,
            f"approval receipt for '{scope}' is bound to commit {want_head[:12]}, not current HEAD; re-approve",
        )
    want_tree = entry.get("tree_sha")
    if want_tree and want_tree != staged_tree_sha(ctx.repo):
        return (
            False,
            f"approval receipt for '{scope}' is bound to tree {want_tree[:12]}, not current tree; re-approve",
        )
    return True, f"approval receipt for '{scope}' by {entry.get('by')} at {entry.get('recorded_at')}"


COMMIT_SUBJECT_RE = re.compile(r"^(?:[a-z0-9][a-z0-9._/-]*: .+|Merge .+|Revert .+)$")


def guard_commit_msg(msg_file: Path, attribution_scan: bool = True) -> tuple[bool, str]:
    try:
        raw = msg_file.read_text(encoding="utf-8")
    except OSError as exc:
        return False, f"could not read commit message file: {exc}"
    lines = [line for line in raw.splitlines() if not line.startswith("#")]
    body = "\n".join(lines).strip()
    if not body:
        return False, "empty commit message"
    if attribution_scan:
        match = ATTRIBUTION_RE.search(body)
        if match:
            return False, f"forbidden agent attribution marker in commit message: '{match.group(0).strip()}'"
    subject = next((line.strip() for line in lines if line.strip()), "")
    if not COMMIT_SUBJECT_RE.match(subject):
        return False, "commit subject must use '<area>: <change>' format"
    return True, "commit message ok"


def _all_paths_match_exempt(paths: list[str], exempt_prefixes: list[str]) -> bool:
    if not paths or not exempt_prefixes:
        return False
    return all(
        any(isinstance(pref, str) and _path_matches_prefix(p, pref) for pref in exempt_prefixes)
        for p in paths
    )


def guard_trust_allows_write(ctx: EvalContext) -> tuple[bool, str]:
    ok, msg = check_ifc_access(ctx.machine, ctx.trust, write=True)
    if not ok:
        return False, msg
    if (ctx.machine.get("policy") or {}).get("path_privacy"):
        for sp in _staged_paths(ctx.repo):
            ok_p, msg_p = check_ifc_access(ctx.machine, ctx.trust, write=True, rel_path=sp)
            if not ok_p:
                return False, msg_p
    return True, msg


def guard_worktree_policy_or_preapproved(ctx: EvalContext) -> tuple[bool, str]:
    policy = ctx.machine.get("policy") or {}
    if not policy.get("worktree_required", False):
        return True, "worktree not required"
    if is_linked_worktree(ctx.repo):
        return True, "inside linked git worktree"
    if ctx.args.get("one_step_skill") == "true":
        if policy.get("allow_one_step_main_commit", False):
            return True, "pre-approved one-step skill on main checkout"
        exempt_paths = policy.get("allow_one_step_main_commit_paths") or []
        target_p = ctx.args.get("target_path", "").strip()
        if exempt_paths and (
            (target_p and any(isinstance(p, str) and _path_matches_prefix(target_p, p) for p in exempt_paths))
            or not target_p
        ):
            return True, "pre-approved path-scoped one-step skill on main checkout"
    return False, "requires a linked git worktree (use git worktree add)"


def guard_all_precommit_gates(ctx: EvalContext) -> tuple[bool, str]:
    for fn in (
        guard_trust_allows_write,
        guard_has_staged_changes,
        guard_context_map_exists,
        guard_no_attribution_in_staged,
        guard_public_privacy_ok,
        guard_no_forbidden_symlinks,
        guard_staged_matches_check_receipt,
    ):
        ok, msg = fn(ctx)
        if not ok:
            return False, msg
    return True, "all pre-commit gates passed"


def _active_agent_env() -> str | None:
    for key in AGENT_SESSION_ENV_KEYS:
        if os.environ.get(key):
            return key
    return None


def _repostate_invocation(repo: Path) -> str:
    if (repo / "repostate" / "repostate.py").is_file():
        return "python3 repostate/repostate.py"
    return "repostate"


def find_enclosing_repostate_repo(target_path: Path) -> Path | None:
    """Walk upward from target_path to find the nearest repo containing repostate/machine.json."""
    cur = target_path.expanduser()
    try:
        cur = cur.resolve(strict=False)
    except OSError:
        cur = cur.absolute()
    if cur.is_file() or not cur.exists():
        cur = cur.parent
    for parent in (cur, *cur.parents):
        if (parent / "repostate" / "machine.json").is_file() and (parent / ".git").exists():
            return parent
    return None


def is_writable_workflow_state(state_id: str) -> bool:
    return state_id == "working" or state_id.startswith("working.")


def _record_private_read(
    trust: dict[str, Any],
    repo_name: str,
    rel_str: str | None,
    explicit_path_privacy: bool,
    policy: dict[str, Any],
    cluster_name: str = "",
) -> None:
    """Record a private store/repo read in session trust metadata without storing sensitive filenames."""
    if explicit_path_privacy and rel_str:
        top = _norm_rel_path(rel_str).split("/", 1)[0]
        scope = f"{repo_name}:{top}" if top else repo_name
    else:
        scope = repo_name
    forbid_web = (
        bool(policy.get("forbid_web_in_session"))
        or explicit_path_privacy
        or repo_name == "proposals"
    )
    allow_cluster_web = bool(policy.get("allow_cluster_web_research")) and not explicit_path_privacy
    sources = trust.setdefault("private_read_sources", [])
    if not isinstance(sources, list):
        sources = []
        trust["private_read_sources"] = sources
    for item in sources:
        if isinstance(item, dict) and item.get("scope") == scope:
            changed = False
            if forbid_web and not item.get("forbid_web"):
                item["forbid_web"] = True
                changed = True
            if cluster_name and item.get("cluster") != cluster_name:
                item["cluster"] = cluster_name
                changed = True
            if allow_cluster_web and not item.get("allow_cluster_web"):
                item["allow_cluster_web"] = True
                changed = True
            if changed:
                trust["private_read"] = True
                save_trust_state(trust)
            return
    sources.append(
        {
            "scope": scope,
            "repo": repo_name,
            "cluster": cluster_name,
            "explicit_path": bool(explicit_path_privacy),
            "forbid_web": forbid_web,
            "allow_cluster_web": allow_cluster_web,
        }
    )
    trust["private_read"] = True
    save_trust_state(trust)


def _private_history_dir() -> Path | None:
    """Optional local history archive directory provided by the companion profiles module when installed."""
    tools_dir = Path(__file__).resolve().parent
    if not (tools_dir / "profiles.py").is_file():
        return None
    try:
        if str(tools_dir) not in sys.path:
            sys.path.insert(0, str(tools_dir))
        import profiles as _profiles
        fn = getattr(_profiles, "history_dir", None)
        return fn() if callable(fn) else None
    except Exception:
        return None


def guard_pre_read(
    target_path: Path,
    clusters_dir: Path | None = None,
    session_id: str | None = None,
) -> tuple[bool, str]:
    """Deterministic pre-read IFC gate: records private-store reads when trusted; blocks private reads when tainted."""
    hdir = _private_history_dir()
    if hdir is not None and target_path.expanduser().resolve().is_relative_to(hdir):
        return False, "Private history archive. Use the aggregate retrospective or the local operator review."
    repo = find_enclosing_repostate_repo(target_path)
    if repo is None:
        return True, "outside repostate-managed repository"

    rel_str: str | None = None
    try:
        rel = target_path.expanduser().resolve(strict=False).relative_to(repo.resolve())
        if rel.parts[:2] == ("repostate", ".runtime"):
            return True, "runtime metadata path"
        rel_str = _norm_rel_path(rel) if rel.parts else None
    except ValueError:
        pass

    prev_session = os.environ.get("REPOSTATE_SESSION_ID")
    if session_id:
        os.environ["REPOSTATE_SESSION_ID"] = session_id
    try:
        trust = load_trust_state()
        machine = load_machine(repo, clusters_dir=clusters_dir)
        shared = trust.get("shared_context")
        target_repo_name = str(machine.get("repo") or repo.name)
        if shared and not _shared_context_allows(shared, repo, target_repo_name):
            privacy, _ = resolve_path_privacy(machine, rel_str)
            if privacy == "private":
                return (
                    False,
                    f"Blocked by IFC trust policy: this session works in '{shared}', a repo other people write, "
                    f"so it cannot read private store '{target_repo_name}"
                    f"{':' + rel_str.split('/', 1)[0] if rel_str else ''}'. Use a session started in the index repo.",
                )
        if trust.get("integrity", "trusted") == "trusted":
            privacy, explicit_path_privacy = resolve_path_privacy(machine, rel_str)
            if privacy == "private":
                _record_private_read(
                    trust,
                    str(machine.get("repo") or repo.name),
                    rel_str,
                    explicit_path_privacy,
                    machine.get("policy") or {},
                    cluster_name=str(machine.get("cluster") or ""),
                )
            return True, "trusted session"
        return check_ifc_access(machine, trust, write=False, rel_path=rel_str)
    finally:
        if session_id:
            if prev_session is None:
                os.environ.pop("REPOSTATE_SESSION_ID", None)
            else:
                os.environ["REPOSTATE_SESSION_ID"] = prev_session


def guard_pre_web(
    cwd: Path | None = None,
    target_repo: str | None = None,
    clusters_dir: Path | None = None,
    session_id: str | None = None,
    auto_taint: bool = True,
) -> tuple[bool, str]:
    """Enforce private-read tripwire before web access and auto-transition clean sessions to web_tainted."""
    prev_session = os.environ.get("REPOSTATE_SESSION_ID")
    if session_id:
        os.environ["REPOSTATE_SESSION_ID"] = session_id
    try:
        trust = load_trust_state()
        integrity = trust.get("integrity", "trusted")
        if integrity == "outside_tainted":
            return (
                False,
                "Blocked by IFC trust policy: session is outside_tainted and cannot make web requests.",
            )
        if trust.get("profile") == "private":
            return (
                False,
                "Blocked by session profile: this is a private-profile session, which never reads the web "
                "directly. Run the lookup in an isolated web worker or start a "
                "web-profile session (profile run web).",
            )

        raw_sources = trust.get("private_read_sources") or []
        sources = [s for s in raw_sources if isinstance(s, dict)]
        forbidden = sorted({str(s.get("scope") or s.get("repo") or "private") for s in sources if s.get("forbid_web")})
        if forbidden:
            return (
                False,
                f"Blocked by IFC trust policy: this session already read private store(s) ({', '.join(forbidden)}), "
                "so it cannot also read the open web directly. Run the web lookup in an isolated web worker "
                "or a fresh session, or run 'repostate trust reset' only if explicitly authorized.",
            )

        # Group non-forbidden private reads by effective unit (cluster when allow_cluster_web is set, else repo).
        def _source_unit(s: dict[str, Any]) -> str:
            if s.get("allow_cluster_web") and s.get("cluster"):
                return f"cluster:{s['cluster']}"
            return f"repo:{s.get('repo') or ''}"

        units = sorted({_source_unit(s) for s in sources if s.get("repo")})
        if len(units) > 1:
            priv_repos = sorted({str(s.get("repo")) for s in sources if s.get("repo")})
            return (
                False,
                f"Blocked by IFC trust policy: this session already read multiple private repos ({', '.join(priv_repos)}), "
                "so it cannot also read the open web directly. Use a fresh session or isolated worker.",
            )

        base = (cwd or Path.cwd()).expanduser()
        cwd_repo = find_enclosing_repostate_repo(base)
        cwd_machine = load_machine(cwd_repo, clusters_dir=clusters_dir) if cwd_repo is not None else None
        cwd_name = str(cwd_machine.get("repo") or cwd_repo.name) if (cwd_machine and cwd_repo) else None
        cwd_cluster = str(cwd_machine.get("cluster") or "") if cwd_machine else ""
        cwd_policy = (cwd_machine.get("policy") or {}) if cwd_machine else {}
        cwd_priv = str(cwd_policy.get("privacy", "private")) if cwd_machine else "general"
        cwd_allow_cluster = bool(cwd_policy.get("allow_cluster_web_research"))

        pinned: str
        pinned_cluster: str | None = trust.get("allowed_target_cluster") if integrity == "web_tainted" else None

        if target_repo and target_repo.strip():
            pinned = target_repo.strip()
            if cwd_name == pinned and cwd_allow_cluster and cwd_cluster:
                pinned_cluster = cwd_cluster
            else:
                for s in sources:
                    if s.get("repo") == pinned and s.get("allow_cluster_web") and s.get("cluster"):
                        pinned_cluster = str(s["cluster"])
                        break
        elif integrity == "web_tainted" and trust.get("allowed_target_repo"):
            pinned = str(trust["allowed_target_repo"])
        else:
            priv_repos = sorted({str(s.get("repo")) for s in sources if s.get("repo")})
            src_cluster = next(
                (str(s["cluster"]) for s in sources if s.get("allow_cluster_web") and s.get("cluster")),
                None,
            )
            if cwd_machine is not None and cwd_name is not None:
                if sources:
                    if src_cluster and cwd_allow_cluster and cwd_cluster == src_cluster:
                        pinned = cwd_name
                        pinned_cluster = src_cluster
                    elif cwd_priv == "private" and cwd_name not in priv_repos:
                        return (
                            False,
                            f"Blocked by IFC trust policy: this session already read private repo(s) ({', '.join(priv_repos)}), "
                            f"which conflicts with web target '{cwd_name}'. Use a fresh session or isolated worker.",
                        )
                    else:
                        pinned = priv_repos[0]
                        pinned_cluster = src_cluster
                else:
                    pinned = cwd_name
                    pinned_cluster = cwd_cluster if (cwd_allow_cluster and cwd_cluster) else None
            else:
                pinned = priv_repos[0] if priv_repos else "workspace"
                pinned_cluster = src_cluster

        conflicts = sorted({
            str(s.get("scope") or s.get("repo"))
            for s in sources
            if s.get("repo") != pinned
            and not (pinned_cluster and s.get("allow_cluster_web") and s.get("cluster") == pinned_cluster)
        })
        if conflicts:
            return (
                False,
                f"Blocked by IFC trust policy: this session already read private repo(s) ({', '.join(conflicts)}), "
                f"which conflicts with web target '{pinned}'. Use a fresh session or isolated worker.",
            )

        if auto_taint:
            if (
                integrity != "web_tainted"
                or trust.get("allowed_target_repo") != pinned
                or trust.get("allowed_target_cluster") != pinned_cluster
                or not trust.get("recall_untrusted")
            ):
                trust["integrity"] = "web_tainted"
                trust["allowed_target_repo"] = pinned
                trust["allowed_target_cluster"] = pinned_cluster
                trust["recall_untrusted"] = True
                save_trust_state(trust)

        c_note = f"; cluster: {pinned_cluster}" if pinned_cluster else ""
        return True, f"pre-web ok (web_tainted; pinned target: {pinned}{c_note})"
    finally:
        if session_id:
            if prev_session is None:
                os.environ.pop("REPOSTATE_SESSION_ID", None)
            else:
                os.environ["REPOSTATE_SESSION_ID"] = prev_session


def guard_pre_edit(
    target_path: Path,
    clusters_dir: Path | None = None,
    session_id: str | None = None,
) -> tuple[bool, str]:
    """Deterministic pre-edit gate: enforces IFC trust, worktree policy, and workflow entry."""
    hdir = _private_history_dir()
    if hdir is not None and target_path.expanduser().resolve().is_relative_to(hdir):
        return False, "Private history archive. Use the aggregate retrospective or the local operator review."
    repo = find_enclosing_repostate_repo(target_path)
    if repo is None:
        return True, "outside repostate-managed repository"

    rel_str: str | None = None
    try:
        rel = target_path.expanduser().resolve(strict=False).relative_to(repo.resolve())
        if rel.parts[:2] == ("repostate", ".runtime"):
            return True, "runtime metadata path"
        rel_str = _norm_rel_path(rel) if rel.parts else None
    except ValueError:
        pass

    prev_session = os.environ.get("REPOSTATE_SESSION_ID")
    if session_id:
        os.environ["REPOSTATE_SESSION_ID"] = session_id
    try:
        machine = load_machine(repo, clusters_dir=clusters_dir)
        trust = load_trust_state()
        runtime = load_runtime_state(repo, machine)
    finally:
        if session_id:
            if prev_session is None:
                os.environ.pop("REPOSTATE_SESSION_ID", None)
            else:
                os.environ["REPOSTATE_SESSION_ID"] = prev_session

    ok_ifc, ifc_msg = check_ifc_access(machine, trust, write=True, rel_path=rel_str)
    if not ok_ifc:
        return False, ifc_msg

    policy = machine.get("policy") or {}
    cli = _repostate_invocation(repo)
    repo_name = machine.get("repo", repo.name)
    exempt_paths = policy.get("allow_one_step_main_commit_paths") or []
    path_exempt = bool(
        rel_str and any(isinstance(p, str) and _path_matches_prefix(rel_str, p) for p in exempt_paths)
    )

    if path_exempt or policy.get("allow_one_step_main_commit"):
        return True, f"pre-edit ok ({repo_name}: one-step exempt path '{rel_str or '.'}')"

    if (
        policy.get("worktree_required")
        and not is_linked_worktree(repo)
    ):
        return (
            False,
            f"'{repo_name}' requires a linked git worktree; main checkout must stay clean. "
            f"Create one with 'git -C {repo} worktree add <worktree-path> -b wt/<topic>', "
            f"then run '{cli} --repo <worktree-path> send START && {cli} --repo <worktree-path> send BEGIN_WORK'.",
        )

    cur = runtime.get("state", "unstarted")
    if not is_writable_workflow_state(cur):
        flat = flatten_states(machine["states"])
        events = list(effective_events(flat, cur).keys())
        if cur == "unstarted":
            return (
                False,
                f"'{repo_name}' is still in state 'unstarted'. "
                f"Run '{cli} --repo {repo} status' and '{cli} --repo {repo} send START' "
                f"(then BEGIN_WORK or SELECT_TASK) before editing files.",
            )
        if cur == "synced":
            preferred = next((e for e in ("BEGIN_WORK", "SELECT_TASK", "MAINTENANCE") if e in events), events[0] if events else "BEGIN_WORK")
            return (
                False,
                f"'{repo_name}' is in state 'synced'. "
                f"Run '{cli} --repo {repo} send {preferred}' before editing files.",
            )
        if cur == "verified" or cur.startswith("verified."):
            return (
                False,
                f"'{repo_name}' is in state '{cur}'; "
                f"run '{cli} --repo {repo} send EDIT' before editing files (clears stale check receipts).",
            )
        hint = f" Allowed events: {', '.join(events)}." if events else ""
        return (
            False,
            f"'{repo_name}' is in non-writable state '{cur}'; advance or resume workflow before editing.{hint}",
        )

    return True, f"pre-edit ok ({repo_name}: {cur})"


def _format_session_start_banner(repo: Path, clusters_dir: Path | None = None, session_id: str | None = None) -> str:
    prev_session = os.environ.get("REPOSTATE_SESSION_ID")
    if session_id:
        os.environ["REPOSTATE_SESSION_ID"] = session_id
    try:
        st = build_status(repo, clusters_dir=clusters_dir)
    finally:
        if session_id:
            if prev_session is None:
                os.environ.pop("REPOSTATE_SESSION_ID", None)
            else:
                os.environ["REPOSTATE_SESSION_ID"] = prev_session

    cli = _repostate_invocation(repo)
    trust = st["trust"]
    priv_scopes = [
        str(s.get("scope") or s.get("repo"))
        for s in (trust.get("private_read_sources") or [])
        if isinstance(s, dict)
    ]
    t_bits = [trust["integrity"]]
    if trust.get("allowed_target_repo"):
        t_bits.append(f"target={trust['allowed_target_repo']}")
    if priv_scopes:
        t_bits.append(f"private_read={','.join(priv_scopes)}")
    lines = [
        f"repostate SessionStart | repo: {st['repo']} | cluster: {st['cluster']} | branch: {st['branch']} | worktree: {st['in_worktree']}",
        f"trust: {' | '.join(t_bits)} | state: {st['state']} | dirty: {st['dirty_paths']}",
    ]
    if st["read_now"]:
        lines.append("read_now: " + ", ".join(st["read_now"]))
    if st.get("available_workflows"):
        lines.append("workflows: " + ", ".join(st["available_workflows"]))
    ready_events = [info["event"] for info in st["allowed_events"] if info.get("ready")]
    ready = [
        f"{info['event']} -> {info['target']}"
        for info in st["allowed_events"]
        if info.get("ready")
    ]
    if ready:
        lines.append("allowed_events: " + "; ".join(ready))
    cur = st["state"]
    if cur == "unstarted":
        lines.append(
            f"Pre-edit gate active: before editing files here or in any other repostate-managed repo, "
            f"run '{cli} --repo <path> send START' and BEGIN_WORK/SELECT_TASK (inside a linked worktree when required)."
        )
    elif is_writable_workflow_state(cur):
        lines.append(
            f"Pre-edit gate active: workflow is in writable state '{cur}' here; before editing files in any other "
            f"repostate-managed repo, run START and BEGIN_WORK/SELECT_TASK (inside a linked worktree when required)."
        )
    elif cur == "synced":
        preferred = next(
            (e for e in ("BEGIN_WORK", "SELECT_TASK", "MAINTENANCE") if e in ready_events),
            ready_events[0] if ready_events else "BEGIN_WORK",
        )
        lines.append(
            f"Pre-edit gate active: before editing files here, run '{cli} --repo {repo} send {preferred}' "
            f"(inside a linked worktree when required); in other repos run START then BEGIN_WORK/SELECT_TASK."
        )
    else:
        ev_hint = ", ".join(ready_events) if ready_events else "status"
        lines.append(
            f"Pre-edit gate active: repo is in non-writable state '{cur}' (ready: {ev_hint}); "
            f"advance to a working state before editing here, or run START then BEGIN_WORK/SELECT_TASK in other repos."
        )
    return "\n".join(lines)


SHORT_CONFIRMATIONS = frozenset({
    "y", "n", "yes", "no", "ok", "okay", "go", "continue", "proceed",
    "push", "commit", "done", "thanks", "thank you", "lgtm", "sure", "yep", "nope",
})


def find_router_config(explicit: Path | None = None) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(explicit)
    env_cfg = os.environ.get("REPOSTATE_ROUTER_CONFIG")
    if env_cfg:
        candidates.append(Path(env_cfg))
    candidates.append(Path(__file__).resolve().parent.parent / "repostate" / "router.json")
    for p in candidates:
        if p.is_file():
            return p
    return None


def _word_boundary_match(text: str, term: str) -> bool:
    escaped = re.escape(term.strip().lower())
    if not escaped:
        return False
    return bool(re.search(rf"(?<![a-z0-9_-]){escaped}(?![a-z0-9_-])", text))


def _prompt_route_already_seen(conversation_id: str | None, prompt_text: str) -> bool:
    """Deduplicate Antigravity PreInvocation so each new user prompt routes at most once."""
    if not conversation_id:
        return False
    seen_dir = Path(os.environ.get("REPOSTATE_SESSION_DIR", str(DEFAULT_SESSION_DIR))) / "prompt-route-seen"
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", conversation_id)
    marker = seen_dir / f"{safe}.sha"
    digest = sha256_bytes(prompt_text.strip().encode("utf-8"))
    try:
        if marker.is_file() and marker.read_text(encoding="utf-8").strip() == digest:
            return True
        seen_dir.mkdir(parents=True, exist_ok=True)
        marker.write_text(digest + "\n", encoding="utf-8")
    except OSError:
        return False
    return False


def route_prompt(
    prompt: str,
    cwd: Path,
    router_path: Path | None = None,
    clusters_dir: Path | None = None,
    session_id: str | None = None,
) -> list[str]:
    """Return concise deterministic repo/skill/IFC routing lines for a user prompt, or []."""
    clean = prompt.strip()
    if len(clean) < 4 or clean.startswith("/") or clean.lower().rstrip(".!?") in SHORT_CONFIRMATIONS:
        return []

    cfg_path = find_router_config(router_path)
    if cfg_path is None:
        return []
    try:
        cfg = read_json(cfg_path)
    except (OSError, RepostateError, ValueError):
        return []

    cfg_root = cfg_path.parent.parent
    projects_root = (cfg_root / cfg.get("projects_root", "..")).resolve()
    text_lower = clean.lower()

    prev_session = os.environ.get("REPOSTATE_SESSION_ID")
    if session_id:
        os.environ["REPOSTATE_SESSION_ID"] = session_id
    try:
        trust = load_trust_state()
    finally:
        if session_id:
            if prev_session is None:
                os.environ.pop("REPOSTATE_SESSION_ID", None)
            else:
                os.environ["REPOSTATE_SESSION_ID"] = prev_session

    current_repo = find_enclosing_repostate_repo(cwd)
    current_repo_name: str | None = None
    if current_repo is not None:
        try:
            cur_m = load_machine(current_repo, clusters_dir=clusters_dir)
            current_repo_name = cur_m.get("repo", current_repo.name)
        except Exception:
            current_repo_name = current_repo.name

    concierge_repo = cfg.get("concierge_repo")
    in_concierge = bool(
        (isinstance(concierge_repo, str) and concierge_repo and current_repo_name == concierge_repo)
        or current_repo_name is None
    )
    ambiguous_names = {
        s.strip().lower()
        for s in (cfg.get("ambiguous_repo_names") or [])
        if isinstance(s, str) and s.strip()
    }

    lines: list[str] = []

    # 1. Dynamic repo matching from repos.toml + curated aliases (no broad keyword false positives)
    repos_toml_rel = cfg.get("repos_toml")
    aliases_map = cfg.get("extra_repo_aliases") or {}
    if repos_toml_rel:
        toml_path = cfg_root / repos_toml_rel
        if toml_path.is_file():
            try:
                parsed = tomllib.loads(toml_path.read_text(encoding="utf-8"))
                repos_list = parsed.get("repo") or []
            except Exception:
                repos_list = []

            scored: list[tuple[int, str, dict[str, Any]]] = []
            for entry in repos_list:
                if not isinstance(entry, dict):
                    continue
                if entry.get("status") in ("archived", "legacy"):
                    continue
                name = str(entry.get("name") or "")
                if not name or name == current_repo_name:
                    continue
                repo_dir_name = str(entry.get("dir") or name)
                score = 0
                if name.lower() not in ambiguous_names and (
                    _word_boundary_match(text_lower, name)
                    or (repo_dir_name != name and _word_boundary_match(text_lower, repo_dir_name))
                ):
                    score += 10
                if in_concierge:
                    for alias in aliases_map.get(name, []):
                        if isinstance(alias, str) and len(alias) >= 4 and _word_boundary_match(text_lower, alias):
                            score += 6
                            break
                if score > 0:
                    scored.append((score, name, entry))

            scored.sort(key=lambda item: (-item[0], item[1]))
            for _score, name, entry in scored[:3]:
                raw_path = entry.get("path")
                repo_dir = (
                    Path(raw_path).expanduser()
                    if isinstance(raw_path, str) and raw_path.strip()
                    else projects_root / str(entry.get("dir") or name)
                )
                privacy = str(entry.get("privacy") or "general")
                state_note = "not cloned"
                wt_note = ""
                cli_hint = "repostate"
                ifc_warn = ""
                if (repo_dir / "repostate" / "machine.json").is_file():
                    try:
                        m = load_machine(repo_dir, clusters_dir=clusters_dir)
                        r = load_runtime_state(repo_dir, m)
                        state_note = f"state={r.get('state', 'unstarted')}"
                        if (m.get("policy") or {}).get("worktree_required"):
                            wt_note = " | worktree_required=true"
                        cli_hint = _repostate_invocation(repo_dir)
                        ok_ifc, ifc_msg = check_ifc_access(m, trust, write=False)
                        if not ok_ifc:
                            ifc_warn = f" | IFC BLOCKED: {ifc_msg}"
                    except Exception:
                        state_note = "repostate present"
                elif privacy == "private" and trust.get("integrity") != "trusted":
                    ifc_warn = f" | IFC WARNING: session is {trust.get('integrity')}; do not open private repo '{name}'"
                lines.append(
                    f"- Repo match: {name} ({repo_dir}) | {state_note}{wt_note}{ifc_warn} | "
                    f"run '{cli_hint} --repo {repo_dir} status' and read AGENTS.md first."
                )

    # 1b. Path-level IFC warning when a tainted session mentions a private path_privacy tier in concierge repo
    if trust.get("integrity", "trusted") != "trusted" and (cfg_root / "repostate" / "machine.json").is_file():
        try:
            concierge_m = load_machine(cfg_root, clusters_dir=clusters_dir)
            path_priv = (concierge_m.get("policy") or {}).get("path_privacy") or {}
            if isinstance(path_priv, dict):
                hit_private = [
                    _norm_rel_path(pref)
                    for pref, lvl in path_priv.items()
                    if lvl == "private"
                    and isinstance(pref, str)
                    and _norm_rel_path(pref)
                    and _word_boundary_match(text_lower, _norm_rel_path(pref))
                ]
                if hit_private:
                    crepo = concierge_m.get("repo", cfg_root.name)
                    targets = ", ".join(f"{crepo}:{p}/" for p in sorted(hit_private))
                    lines.append(
                        f"- IFC WARNING: session is {trust.get('integrity')}; "
                        f"private store path(s) {targets} are blocked."
                    )
        except Exception:
            pass

    # 2. Skill trigger matching
    matched_non_concierge_repos: list[str] = []
    for ln in lines:
        m_repo = re.match(r"^- Repo match: ([^\s(]+)", ln)
        if m_repo and m_repo.group(1) != concierge_repo:
            matched_non_concierge_repos.append(m_repo.group(1))
    cwd_repo_obj = find_enclosing_repostate_repo(cwd)
    cwd_non_concierge: str | None = None
    if cwd_repo_obj is not None:
        try:
            cwd_m = load_machine(cwd_repo_obj, clusters_dir=clusters_dir)
            rname = str(cwd_m.get("repo") or cwd_repo_obj.name)
            if rname != concierge_repo:
                cwd_non_concierge = rname
        except Exception:
            pass

    skill_hits = 0
    for skill in cfg.get("skills") or []:
        if skill_hits >= 2 or not isinstance(skill, dict):
            break
        sname = skill.get("name")
        hint = skill.get("hint", "")
        triggers = skill.get("triggers") or []
        if not sname or not triggers:
            continue
        if any(re.search(pat, text_lower) for pat in triggers if isinstance(pat, str)):
            if skill.get("project_scoped_outside_concierge") and (matched_non_concierge_repos or cwd_non_concierge):
                target_list = ", ".join(matched_non_concierge_repos or [cwd_non_concierge or ""])
                lines.append(
                    f"- Skill match: {sname} (project-scoped for {target_list}) — "
                    f"Do full research directly inside that repo under its own rules (teammates do not have access to {concierge_repo})."
                )
            else:
                lines.append(f"- Skill match: {sname} — {hint}")
            if skill.get("warn_on_forbid_web_private_read"):
                forbidden_priv = sorted({
                    str(s.get("scope") or s.get("repo"))
                    for s in (trust.get("private_read_sources") or [])
                    if isinstance(s, dict) and s.get("forbid_web")
                })
                if forbidden_priv:
                    lines.append(
                        f"- IFC WARNING: session already read private store(s) ({', '.join(forbidden_priv)}); "
                        "direct web search is blocked — use a fresh session or isolated worker."
                    )
            skill_hits += 1

    return lines


def _extract_apply_patch_paths(targs: Any) -> list[str]:
    """Extract target file paths from Codex apply_patch payloads (structured operations or patch text)."""
    paths: list[str] = []
    if isinstance(targs, str):
        for pat in (
            r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s+(.+?)\s*$",
            r"^\*\*\*\s+Move\s+to:\s+(.+?)\s*$",
        ):
            for match in re.findall(pat, targs, flags=re.MULTILINE):
                if match.strip() and match.strip() not in paths:
                    paths.append(match.strip())
        return paths
    if not isinstance(targs, dict):
        return paths
    ops = targs.get("operations")
    if isinstance(ops, list):
        for op in ops:
            if not isinstance(op, dict):
                continue
            for key in ("path", "file_path", "move_path"):
                val = op.get(key)
                if isinstance(val, str) and val.strip() and val.strip() not in paths:
                    paths.append(val.strip())
    for key in ("command", "patch", "input", "diff", "content"):
        raw = targs.get(key)
        if isinstance(raw, str) and raw.strip():
            for p in _extract_apply_patch_paths(raw):
                if p not in paths:
                    paths.append(p)
    for key in ("file_path", "path"):
        val = targs.get(key)
        if isinstance(val, str) and val.strip() and val.strip() not in paths:
            paths.append(val.strip())
    raw_paths = targs.get("paths")
    if isinstance(raw_paths, list):
        for val in raw_paths:
            if isinstance(val, str) and val.strip() and val.strip() not in paths:
                paths.append(val.strip())
    return paths


WEB_TOOLS_BY_HARNESS: dict[str, frozenset[str]] = {
    "antigravity": frozenset({
        "search_web",
        "read_url_content",
        "browser_subagent",
        "open_browser_url",
        "web_search",
        "web_fetch",
    }),
    "claude": frozenset({"WebSearch", "WebFetch"}),
    "codex": frozenset({"web_search", "web_fetch", "WebSearch", "WebFetch"}),
    "pi": frozenset({"web_search", "web_fetch", "WebSearch", "WebFetch"}),
}


SHELL_TOOL_NAMES = frozenset({
    "Bash", "bash", "shell", "exec_command", "run_shell_command", "run_command", "PowerShell", "powershell",
})
# Shell commands that fetch from the network. A heuristic: it catches ordinary use, not a determined
# model (`python -c ...`); OS-enforced session profiles are the boundary.
WEB_COMMAND_RE = re.compile(
    r"(?:^|[\s;&|(`$])(?:(?:curl|wget|httpie|xh|lynx|w3m|elinks|aria2c|http|https)(?:\.exe)?"
    # Windows: PowerShell cmdlets and aliases, BITS, and the .NET web clients.
    r"|(?i:invoke-webrequest|invoke-restmethod|iwr|irm|start-bitstransfer|bitsadmin(?:\.exe)?))(?=\s|$)"
    r"|(?i:\bnet\.webclient\b|\bnet\.http\.httpclient\b)"
)
WEB_MCP_HINTS = ("chrome", "browser", "fetch", "web", "search", "navigate")


def is_web_tool_name(harness: str, tname: str) -> bool:
    if tname in WEB_TOOLS_BY_HARNESS.get(harness, frozenset()):
        return True
    low = tname.lower()
    return low.startswith("mcp__") and any(h in low for h in WEB_MCP_HINTS)


def shell_command_text(targs: Any) -> str:
    if isinstance(targs, dict):
        for key in ("command", "cmd", "script", "CommandLine"):
            val = targs.get(key)
            if isinstance(val, str):
                return val
            if isinstance(val, list) and all(isinstance(v, str) for v in val):
                return " ".join(val)
    if isinstance(targs, str):
        return targs
    return ""


def _shell_text(command: str) -> str:
    """On Windows, backslashes in commands are path separators (PowerShell, cmd), not escapes.

    Reading them as `/` keeps `C:\\Users\\x` one path; a bash escape read as a separator only makes
    the guard see more paths, never fewer."""
    return command.replace("\\", "/") if IS_WINDOWS else command


def expand_shell_path(raw: str) -> str:
    """Expand ~, $HOME, ${VAR}, PowerShell $env:VAR and cmd %VAR%, and Git bash /c/... drives."""
    text = re.sub(r"\$env:(\w+)", lambda m: os.environ.get(m.group(1), m.group(0)), raw, flags=re.IGNORECASE)
    if IS_WINDOWS:
        text = re.sub(r"%(\w+)%", lambda m: os.environ.get(m.group(1), m.group(0)), text)
        text = re.sub(r"^/([a-zA-Z])(?=/|$)", lambda m: m.group(1).upper() + ":", text)
    text = os.path.expandvars(text)
    return os.path.expanduser(text)


def shell_command_paths(command: str, cwd: Path, limit: int = 64) -> list[str]:
    """Paths a shell command names: tokens with a slash, ~ or a variable, or existing names in cwd."""
    text = _shell_text(command)
    try:
        tokens = shlex.split(text, posix=True)
    except ValueError:
        tokens = text.split()
    found: list[str] = []
    for tok in tokens[: limit * 4]:
        tok = tok.strip().lstrip("<>").rstrip(";|&)")
        if not tok or tok.startswith("-") or "=" in tok.split("/", 1)[0]:
            continue
        if "/" in tok or tok.startswith(("~", "$", "%")):
            found.append(expand_shell_path(tok))
        elif re.fullmatch(r"[\w.@+-]+", tok) and (cwd / tok).exists():
            found.append(tok)
        if len(found) >= limit:
            break
    return found


# git calls that print file contents from history (names, subjects and stats are allowed).
GIT_CONTENT_ALWAYS = frozenset({
    "show", "cat-file", "grep", "archive", "bundle", "format-patch", "blame", "annotate", "difftool", "range-diff",
})
GIT_PATCH_LOGS = frozenset({"log", "whatchanged", "reflog", "diff-tree", "diff-index", "diff-files"})
GIT_NAME_ONLY_FLAGS = frozenset({
    "--stat", "--name-only", "--name-status", "--shortstat", "--numstat", "--dirstat", "--summary", "--quiet",
    "--exit-code", "--compact-summary", "--no-patch", "-s", "--raw",
})
_GIT_VALUE_OPTS = frozenset({
    "-n", "--max-count", "--skip", "--since", "--after", "--until", "--before",
    "--author", "--committer", "--grep", "--format", "--pretty", "--date",
    "-S", "-G", "-L", "-e", "-f", "-o", "--output", "-U", "--unified",
    "--diff-filter", "--sort", "--color", "--abbrev", "-O", "--relative",
    "--src-prefix", "--dst-prefix", "--inter-hunk-context", "--max-depth",
})
_SHELL_OPS = frozenset({";", "&&", "||", "|", "&", "(", ")", "|&", ";;", "\n"})


def _git_split_args(args: list[str]) -> tuple[list[str], list[str], bool]:
    if "--" in args:
        idx = args.index("--")
        return args[:idx], args[idx + 1:], True
    return args, [], False


def _git_positional(before_dd: list[str]) -> list[str]:
    pos: list[str] = []
    j = 0
    while j < len(before_dd):
        a = before_dd[j]
        if a in _GIT_VALUE_OPTS:
            j += 2
            continue
        if a.startswith("-"):
            j += 1
            continue
        pos.append(a)
        j += 1
    return pos


def _extract_rev_path(token: str) -> tuple[bool, str | None]:
    """Parse git `rev:path` / `:[0-3]:path` / `:/search`. Returns (is_rev_spec, narrow_path_or_none)."""
    if ":" not in token or "://" in token:
        return False, None
    if token.startswith(":/"):
        return True, None
    if re.match(r"^:[0-3]:", token):
        rel = token[3:]
        return True, rel or None
    rel = token.split(":", 1)[1]
    return True, rel or None


def _is_safe_narrow_path(path_arg: str) -> bool:
    """True only when a git pathspec names a concrete relative path (not `.`, glob, magic, or escape)."""
    p = path_arg.strip()
    if not p or p in (".", "./") or p.startswith(("/", ":")):
        return False
    if any(c in p for c in "*?["):
        return False
    parts = Path(p).parts
    if not parts or all(seg == "." for seg in parts) or ".." in parts:
        return False
    return True


def _git_prints_content(sub: str, args: list[str]) -> bool:
    if sub not in GIT_CONTENT_ALWAYS and sub not in GIT_PATCH_LOGS and sub != "diff":
        return False
    before_dd, _, _ = _git_split_args(args)
    if any(_extract_rev_path(a)[0] for a in _git_positional(before_dd)):
        return True  # rev:path
    if sub in GIT_CONTENT_ALWAYS:
        return True
    patch = any(a in ("-p", "-u", "-c", "--patch", "--patch-with-stat", "--full-diff", "--cc") or
                a.startswith(("-L", "-U", "--unified", "--word-diff", "-S", "-G", "--pickaxe", "--patch"))
                for a in before_dd)
    if sub in GIT_PATCH_LOGS:
        return patch
    if sub == "diff":
        return patch or not any(a in GIT_NAME_ONLY_FLAGS or a.startswith("--stat=") for a in before_dd)
    return False


def git_history_reads(command: str, cwd: Path) -> list[tuple[Path, list[str]]]:
    """Each git call in a shell command that prints file contents: (repo dir, paths it is limited to).

    An empty path list means the whole repository (no safe path narrowing). `rev:path` counts as that path.
    A heuristic like the rest of the shell checks; the profiles' denied `.git` is the boundary."""
    text = _shell_text(command)
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        tokens = text.split()
    segments: list[list[str]] = [[]]
    for tok in tokens:
        if tok in _SHELL_OPS:
            segments.append([])
        else:
            segments[-1].append(tok)
    found: list[tuple[Path, list[str]]] = []
    for seg in segments:
        if len(seg) >= 2 and seg[0] in ("cd", "pushd"):
            cwd = cwd / Path(expand_shell_path(seg[1]))
            continue
        i = 0
        while i < len(seg) and (re.fullmatch(r"\w+=.*", seg[i]) or seg[i] in ("command", "exec", "env", "time")):
            i += 1
        if i >= len(seg) or Path(seg[i]).name.lower() not in ("git", "git.exe"):
            continue
        i += 1
        repo_dir = cwd
        while i < len(seg) and seg[i].startswith("-"):
            opt = seg[i]
            if opt == "-C" and i + 1 < len(seg):
                repo_dir = repo_dir / Path(expand_shell_path(seg[i + 1]))
                i += 2
                continue
            if opt.startswith("-C") and len(opt) > 2:
                repo_dir = repo_dir / Path(expand_shell_path(opt[2:]))
                i += 1
                continue
            if opt == "--git-dir" and i + 1 < len(seg):
                gd = repo_dir / Path(expand_shell_path(seg[i + 1]))
                repo_dir = gd.parent if gd.name == ".git" else gd
                i += 2
                continue
            if opt.startswith("--git-dir="):
                gd = repo_dir / Path(expand_shell_path(opt.split("=", 1)[1]))
                repo_dir = gd.parent if gd.name == ".git" else gd
                i += 1
                continue
            if opt in ("-c", "--work-tree", "--namespace") and i + 1 < len(seg):
                i += 2
                continue
            i += 1
        if i >= len(seg):
            continue
        sub = seg[i]
        args = seg[i + 1:]
        if not _git_prints_content(sub, args):
            continue
        before_dd, after_dd, has_dd = _git_split_args(args)
        pos = _git_positional(before_dd)
        rev_paths: list[str] = []
        other_pos: list[str] = []
        whole_repo = False
        for a in pos:
            is_rev, rel = _extract_rev_path(a)
            if is_rev:
                if rel is not None and _is_safe_narrow_path(rel):
                    rev_paths.append(rel)
                elif not (has_dd and a.startswith(":/")):
                    whole_repo = True
            else:
                other_pos.append(a)
        paths: list[str] = []
        if has_dd:
            dd_paths = [a for a in after_dd if a]
            if not whole_repo and dd_paths and all(_is_safe_narrow_path(p) for p in dd_paths):
                paths = rev_paths + dd_paths
        elif not whole_repo:
            cand = other_pos
            if sub == "grep" and not any(
                a in ("-e", "-f") or a.startswith(("-e", "-f", "--file=")) for a in before_dd
            ):
                cand = other_pos[1:]  # first positional arg is the search pattern, not a pathspec
            existing = [a for a in cand if _is_safe_narrow_path(a) and (repo_dir / a).exists()]
            if sub == "show" and len(existing) != len(other_pos):
                paths = []  # bare rev alongside rev:path prints the full commit
            else:
                paths = rev_paths + existing
        found.append((repo_dir, paths))
    return found


def guard_git_history(repo_dir: Path, clusters_dir: Path | None = None,
                      session_id: str | None = None) -> tuple[bool, str]:
    """A session that read the web may not read the whole history of a repo that has private paths."""
    repo = find_enclosing_repostate_repo(repo_dir)
    if repo is None:
        return True, "outside repostate-managed repository"
    prev_session = os.environ.get("REPOSTATE_SESSION_ID")
    if session_id:
        os.environ["REPOSTATE_SESSION_ID"] = session_id
    try:
        trust = load_trust_state()
        if trust.get("integrity", "trusted") == "trusted" and not trust.get("shared_context"):
            return True, "trusted session"
        machine = load_machine(repo, clusters_dir=clusters_dir)
        policy = machine.get("policy") or {}
        private = sorted(p for p, lvl in (policy.get("path_privacy") or {}).items() if lvl == "private")
        name = str(machine.get("repo") or repo.name)
        if not private:
            shared = trust.get("shared_context")
            if shared and not _shared_context_allows(shared, repo, name):
                privacy, _ = resolve_path_privacy(machine, None)
                if privacy == "private":
                    return (
                        False,
                        f"Blocked by IFC trust policy: this session works in '{shared}', a repo other people write, "
                        f"so it cannot read private store '{name}'. Use a session started in the index repo.",
                    )
            return check_ifc_access(machine, trust, write=False, rel_path=None)
        return (
            False,
            f"Blocked by IFC trust policy: this git command prints file contents from '{name}', which holds "
            f"private paths ({', '.join(p.rstrip('/*') for p in private)}). Name the paths it may read after "
            f"`--` (for example `git diff -- tools/`); `git log`, `--stat` and `--name-only` are fine.",
        )
    finally:
        if session_id:
            if prev_session is None:
                os.environ.pop("REPOSTATE_SESSION_ID", None)
            else:
                os.environ["REPOSTATE_SESSION_ID"] = prev_session


def _index_registry() -> dict[str, Any]:
    """The repo index (repos.toml) next to this script, when there is one (never in vendored copies)."""
    reg_path = Path(__file__).resolve().parent.parent / "repos.toml"
    if not reg_path.is_file():
        return {}
    try:
        import tomllib

        with open(reg_path, "rb") as fh:
            return tomllib.load(fh)
    except (OSError, ValueError, ImportError):
        return {}


def _registry_repo_for(path: Path) -> dict[str, Any] | None:
    """The repos.toml entry whose checkout or worktree contains path, if any."""
    reg = _index_registry()
    if not reg:
        return None
    base = Path(os.environ.get("REPOSTATE_PROJECTS_ROOT") or Path(__file__).resolve().parent.parent.parent).expanduser()
    try:
        here = path.expanduser().resolve(strict=False)
    except OSError:
        return None
    for repo in reg.get("repo", []):
        raw = repo.get("path") or repo.get("dir") or repo.get("name")
        if not raw:
            continue
        rdir = Path(raw).expanduser()
        rdir = rdir if rdir.is_absolute() else base / rdir
        wt = base / ".worktrees" / Path(raw).name
        for root in (rdir, wt):
            try:
                root = root.resolve(strict=False)
            except OSError:
                continue
            if here == root or root in here.parents:
                return repo
    return None


def shared_repo_for(cwd: Path) -> str | None:
    """Name of the repos.toml repo with `writers = "shared"` that contains cwd, if any."""
    entry = _registry_repo_for(cwd)
    if entry and entry.get("writers") == "shared" and entry.get("name"):
        return str(entry["name"])
    return None


def _shared_context_allows(shared_repo: str, target_repo_path: Path, target_repo_name: str) -> bool:
    """True when a session anchored in shared_repo may read target_repo_path.

    The boundary comes strictly from repos.toml (never from a shared repo's own machine.json):
    either the same repo or another `writers = "shared"` repo with the same non-empty `shared_group`.
    """
    reg = _index_registry()
    if not reg:
        return target_repo_name == shared_repo
    target_entry = _registry_repo_for(target_repo_path)
    if target_entry is None:
        return False
    if str(target_entry.get("name") or "") == shared_repo:
        return True
    if target_entry.get("writers") != "shared":
        return False
    target_group = target_entry.get("shared_group")
    if not isinstance(target_group, str) or not target_group.strip():
        return False
    for entry in reg.get("repo", []):
        if str(entry.get("name") or "") == shared_repo and entry.get("writers") == "shared":
            return entry.get("shared_group") == target_group
    return False


def apply_session_context(cwd: Path | None, session_id: str | None = None) -> None:
    """Seed session trust from the launch profile (profile run) and from shared repos.

    REPOSTATE_PROFILE=web marks the session web_tainted, pinned to REPOSTATE_PROFILE_TARGET;
    =private marks it so direct web access is refused. A session that works in a repo other
    people write (repos.toml writers = "shared") is kept away from other private stores."""
    profile = os.environ.get("REPOSTATE_PROFILE", "").strip()
    shared = shared_repo_for(cwd) if cwd is not None else None
    if not profile and not shared:
        return
    prev_session = os.environ.get("REPOSTATE_SESSION_ID")
    if session_id:
        os.environ["REPOSTATE_SESSION_ID"] = session_id
    try:
        trust = load_trust_state()
        changed = False
        if profile and trust.get("profile") != profile:
            trust["profile"] = profile
            changed = True
            if profile == "web" and trust.get("integrity", "trusted") == "trusted":
                trust["integrity"] = "web_tainted"
                trust["allowed_target_repo"] = os.environ.get("REPOSTATE_PROFILE_TARGET") or None
                trust["recall_untrusted"] = True
        if shared and trust.get("shared_context") != shared and not trust.get("shared_context"):
            trust["shared_context"] = shared
            trust["recall_untrusted"] = True
            changed = True
        if changed:
            save_trust_state(trust)
    finally:
        if session_id:
            if prev_session is None:
                os.environ.pop("REPOSTATE_SESSION_ID", None)
            else:
                os.environ["REPOSTATE_SESSION_ID"] = prev_session


def observe_local_history(harness, event, raw, rc, output):
    # The vendored single-file engine has no history adapter. Only the canonical pilot can collect.
    home = Path.home()
    hdir = _private_history_dir()
    if (sys.platform != "darwin" or Path(__file__).resolve() != (home / ".local/bin/repostate").resolve()
            or hdir is None or not (hdir / "history.sqlite3").is_file()):
        return
    try:
        import live_history
        payload = json.loads(raw)
        if isinstance(payload, dict):
            denied = harness == "antigravity" and event == "pre-tool-use" and json.loads(output or "{}").get("decision") == "deny"
            live_history.observe(harness, event, payload, rc, denied, live_history.session_restricted)
    except Exception as exc:
        # Preserve guard decisions when storage, optional adapters or hook payloads fail.
        print(f"History receipt unavailable ({type(exc).__name__}).", file=sys.stderr)


def handle_harness_hook(
    harness: str,
    event: str,
    stdin_text: str,
    clusters_dir: Path | None = None,
    router_path: Path | None = None,
) -> tuple[int, str, str]:
    """Handle harness lifecycle hooks (SessionStart / PreToolUse / PromptRoute) over stdin/stdout JSON."""
    payload: dict[str, Any] = {}
    if stdin_text.strip():
        try:
            parsed = json.loads(stdin_text)
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            payload = {}

    session_id = payload.get("conversationId") or payload.get("session_id")
    if not isinstance(session_id, str) or not session_id.strip():
        session_id = None

    token = _hook_conversation.set(session_id)
    try:
        return _dispatch_hook(harness, event, payload, resolve_session_id(), clusters_dir, router_path)
    finally:
        _hook_conversation.reset(token)


def _dispatch_hook(harness: str, event: str, payload: dict, session_id: str,
                   clusters_dir: Path | None, router_path: Path | None) -> tuple[int, str, str]:
    if event == "prompt-route":
        prompt_text = (
            payload.get("prompt")
            or payload.get("lastUserInput")
            or payload.get("user_prompt")
            or ""
        )
        if not isinstance(prompt_text, str) or not prompt_text.strip():
            return (0, "{}\n", "") if harness == "antigravity" else (0, "", "")
        if harness == "antigravity" and _prompt_route_already_seen(session_id, prompt_text):
            return 0, "{}\n", ""
        cwd_raw = payload.get("cwd")
        if not cwd_raw and isinstance(payload.get("workspacePaths"), list) and payload["workspacePaths"]:
            cwd_raw = payload["workspacePaths"][0]
        cwd = Path(cwd_raw) if isinstance(cwd_raw, str) and cwd_raw.strip() else Path.cwd()
        hints = route_prompt(
            prompt_text,
            cwd,
            router_path=router_path,
            clusters_dir=clusters_dir,
            session_id=session_id,
        )
        if not hints:
            return (0, "{}\n", "") if harness == "antigravity" else (0, "", "")
        banner = "repostate PromptRoute:\n" + "\n".join(hints)
        if harness == "antigravity":
            out = json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": banner}}]}) + "\n"
            return 0, out, ""
        return 0, banner + "\n", ""

    if event == "session-start":
        cwd_raw = payload.get("cwd")
        if not cwd_raw and isinstance(payload.get("workspacePaths"), list) and payload["workspacePaths"]:
            cwd_raw = payload["workspacePaths"][0]
        cwd = Path(cwd_raw) if isinstance(cwd_raw, str) and cwd_raw.strip() else Path.cwd()
        apply_session_context(cwd, session_id=session_id)
        repo = find_enclosing_repostate_repo(cwd)
        if repo is None:
            return (0, "{}\n", "") if harness == "antigravity" else (0, "", "")
        banner = _format_session_start_banner(repo, clusters_dir=clusters_dir, session_id=session_id)
        if harness == "antigravity":
            out = json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": banner}}]}) + "\n"
            return 0, out, ""
        return 0, banner + "\n", ""

    if event == "pre-tool-use":
        target_paths: list[str] = []
        read_paths: list[str] = []
        if harness == "antigravity":
            tc = payload.get("toolCall") or {}
            tname = str(tc.get("name") or "")
            targs = tc.get("args") or {}
            if tname in ("edit_file", "write_file"):
                p = targs.get("Path") or targs.get("path")
                if isinstance(p, str) and p.strip():
                    target_paths.append(p)
            elif tname == "read_file":
                p = targs.get("Path") or targs.get("path")
                if isinstance(p, str) and p.strip():
                    read_paths.append(p)
        elif harness == "pi":
            tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
            tname = str(payload.get("tool_name") or tc.get("name") or "")
            targs = payload.get("tool_input") if "tool_input" in payload else tc.get("args")
            if tname == "apply_patch":
                target_paths.extend(_extract_apply_patch_paths(targs))
            elif tname in ("edit", "write", "Edit", "Write", "MultiEdit", "NotebookEdit", "edit_file", "write_file") and isinstance(targs, dict):
                for key in ("path", "file_path", "Path", "notebook_path"):
                    p = targs.get(key)
                    if isinstance(p, str) and p.strip():
                        target_paths.append(p)
                        break
            elif tname in ("read", "grep", "find", "ls", "Read", "Grep", "Glob", "read_file") and isinstance(targs, dict):
                for key in ("path", "file_path", "Path"):
                    p = targs.get(key)
                    if isinstance(p, str) and p.strip():
                        read_paths.append(p)
                        break
        else:
            tname = str(payload.get("tool_name") or "")
            targs = payload.get("tool_input")
            if tname == "apply_patch":
                target_paths.extend(_extract_apply_patch_paths(targs))
            elif tname in ("Edit", "Write", "MultiEdit", "NotebookEdit") and isinstance(targs, dict):
                for key in ("file_path", "path", "notebook_path"):
                    p = targs.get(key)
                    if isinstance(p, str) and p.strip():
                        target_paths.append(p)
                        break
            elif tname in ("Read", "Grep", "Glob") and isinstance(targs, dict):
                for key in ("file_path", "path"):
                    p = targs.get(key)
                    if isinstance(p, str) and p.strip():
                        read_paths.append(p)
                        break

        cwd_raw = payload.get("cwd")
        if not cwd_raw and isinstance(payload.get("workspacePaths"), list) and payload["workspacePaths"]:
            cwd_raw = payload["workspacePaths"][0]
        hook_cwd = Path(cwd_raw) if isinstance(cwd_raw, str) and cwd_raw.strip() else Path.cwd()
        apply_session_context(hook_cwd, session_id=session_id)
        shell_is_web = False
        if tname in SHELL_TOOL_NAMES:
            command = shell_command_text(targs)
            if command:
                shell_is_web = bool(WEB_COMMAND_RE.search(command))
                read_paths.extend(shell_command_paths(command, hook_cwd))
                for git_dir, git_paths in git_history_reads(command, hook_cwd):
                    if git_paths:
                        read_paths.extend(str(git_dir / gp) for gp in git_paths)
                        continue
                    ok, msg = guard_git_history(git_dir, clusters_dir=clusters_dir, session_id=session_id)
                    if not ok:
                        reason = f"repostate pre-read BLOCKED: {msg}"
                        if harness == "antigravity":
                            return 0, json.dumps({"decision": "deny", "reason": reason}) + "\n", ""
                        return 2, "", reason + "\n"

        if not cwd_raw and isinstance(payload.get("workspacePaths"), list) and payload["workspacePaths"]:
            cwd_raw = payload["workspacePaths"][0]
        base_dir = Path(cwd_raw) if isinstance(cwd_raw, str) and cwd_raw.strip() else Path.cwd()

        if shell_is_web or is_web_tool_name(harness, tname):
            ok, msg = guard_pre_web(cwd=base_dir, clusters_dir=clusters_dir, session_id=session_id)
            if not ok:
                reason = f"repostate pre-web BLOCKED: {msg}"
                if harness == "antigravity":
                    return 0, json.dumps({"decision": "deny", "reason": reason}) + "\n", ""
                return 2, "", reason + "\n"

        for raw_p in read_paths:
            candidate = Path(raw_p).expanduser()
            if not candidate.is_absolute():
                candidate = base_dir / candidate
            ok, msg = guard_pre_read(candidate, clusters_dir=clusters_dir, session_id=session_id)
            if not ok:
                reason = f"repostate pre-read BLOCKED: {msg}"
                if harness == "antigravity":
                    return 0, json.dumps({"decision": "deny", "reason": reason}) + "\n", ""
                return 2, "", reason + "\n"
        if not target_paths and tname == "apply_patch":
            target_paths.append(str(base_dir))
        for raw_p in target_paths:
            candidate = Path(raw_p).expanduser()
            if not candidate.is_absolute():
                candidate = base_dir / candidate
            ok, msg = guard_pre_edit(candidate, clusters_dir=clusters_dir, session_id=session_id)
            if not ok:
                reason = f"repostate pre-edit BLOCKED: {msg}"
                if harness == "antigravity":
                    return 0, json.dumps({"decision": "deny", "reason": reason}) + "\n", ""
                return 2, "", reason + "\n"

        if harness == "antigravity":
            return 0, json.dumps({"decision": "allow"}) + "\n", ""
        return 0, "", ""

    raise RepostateError(f"Unsupported hook event '{event}'")


def guard_smart_precommit(ctx: EvalContext, strict_receipt: bool = False) -> tuple[bool, str]:
    """Enforce hard invariants always; reuse SHA-bound receipt or run checks on demand."""
    for fn in (
        guard_trust_allows_write,
        guard_has_staged_changes,
        guard_context_map_exists,
        guard_no_attribution_in_staged,
        guard_public_privacy_ok,
        guard_no_forbidden_symlinks,
    ):
        ok, msg = fn(ctx)
        if not ok:
            return False, msg

    policy = ctx.machine.get("policy") or {}
    exempt_paths = policy.get("allow_one_step_main_commit_paths") or []
    staged_exempt = _all_paths_match_exempt(_staged_paths(ctx.repo), exempt_paths)
    if (
        _active_agent_env()
        and ctx.runtime.get("state") == "unstarted"
        and not policy.get("allow_one_step_main_commit")
        and not staged_exempt
    ):
        cli = _repostate_invocation(ctx.repo)
        return (
            False,
            f"agent session never initialized repostate (state is still 'unstarted'); "
            f"run '{cli} status' and advance through START -> BEGIN_WORK/SELECT_TASK -> CHECK before committing",
        )

    ok_receipt, receipt_msg = guard_staged_matches_check_receipt(ctx)
    if ok_receipt:
        return True, f"smart pre-commit ok ({receipt_msg})"
    if strict_receipt:
        return False, receipt_msg
    ok_run, run_msg = guard_run_checks_and_record_receipt(ctx)
    if not ok_run:
        return False, run_msg
    return True, f"smart pre-commit ok (on-demand checks passed: {run_msg})"


def guard_commit_ready(ctx: EvalContext) -> tuple[bool, str]:
    for fn in (
        guard_trust_allows_write,
        guard_has_staged_changes,
        guard_no_attribution_in_staged,
        guard_no_attribution_in_message,
        guard_public_privacy_ok,
        guard_no_forbidden_symlinks,
        guard_staged_matches_check_receipt,
    ):
        ok, msg = fn(ctx)
        if not ok:
            return False, msg
    return True, "commit gates passed"


GUARDS: dict[str, GuardFn] = {
    "always": guard_always,
    "git_clean": guard_git_clean,
    "has_staged_changes": guard_has_staged_changes,
    "git_in_worktree": guard_git_in_worktree,
    "git_on_main": guard_git_on_main,
    "git_can_ff_only": guard_git_can_ff_only,
    "context_map_exists": guard_context_map_exists,
    "no_attribution_in_staged": guard_no_attribution_in_staged,
    "no_attribution_in_message": guard_no_attribution_in_message,
    "no_forbidden_symlinks": guard_no_forbidden_symlinks,
    "public_privacy_ok": guard_public_privacy_ok,
    "run_checks_and_record_receipt": guard_run_checks_and_record_receipt,
    "staged_matches_check_receipt": guard_staged_matches_check_receipt,
    "has_approval_receipt": guard_has_approval_receipt,
    "trust_allows_write": guard_trust_allows_write,
    "worktree_policy_or_preapproved": guard_worktree_policy_or_preapproved,
    "all_precommit_gates": guard_all_precommit_gates,
    "commit_ready": guard_commit_ready,
}


def action_git_fetch_and_ff(ctx: EvalContext) -> str:
    upstream = run_git(ctx.repo, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
    if upstream.returncode != 0 or not upstream.stdout.strip():
        return "no upstream; skipped fetch/pull"
    remote = upstream.stdout.strip().split("/", 1)[0]
    run_git(ctx.repo, "fetch", remote, check=True)
    counts = run_git(ctx.repo, "rev-list", "--left-right", "--count", "HEAD...@{u}", check=True)
    ahead, behind = (int(x) for x in counts.stdout.split())
    if ahead > 0 and behind > 0:
        raise RepostateError(f"Diverged from upstream ({ahead} ahead, {behind} behind); stopped cleanly.")
    if behind > 0:
        run_git(ctx.repo, "pull", "--ff-only", check=True)
        return f"fast-forwarded {behind} commit(s)"
    return f"already up to date ({ahead} local ahead)"


def action_git_commit(ctx: EvalContext) -> str:
    msg = ctx.args.get("message", "").strip()
    if not msg:
        raise RepostateError("git_commit requires --arg message=<commit message>")
    proc = subprocess.run(
        ["git", "commit", "-q", "-F", "-"],
        cwd=ctx.repo,
        input=msg + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RepostateError(f"git commit failed: {(proc.stdout + proc.stderr).strip()}")
    head = run_git(ctx.repo, "rev-parse", "--short", "HEAD", check=True).stdout.strip()
    return f"committed {head}"


def action_record_context(ctx: EvalContext) -> str:
    for key, val in ctx.args.items():
        if key != "message":
            ctx.runtime.setdefault("context", {})[key] = val
    return "context updated"


def action_clear_check_receipts(ctx: EvalContext) -> str:
    receipts = load_receipts(ctx.repo)
    receipts["checks"] = {}
    save_receipts(ctx.repo, receipts)
    return "cleared stale check receipts"


def action_clear_runtime_context(ctx: EvalContext) -> str:
    ctx.runtime["context"] = {}
    return "cleared runtime context"


ACTIONS: dict[str, ActionFn] = {
    "git_fetch_and_ff": action_git_fetch_and_ff,
    "git_commit": action_git_commit,
    "record_context": action_record_context,
    "clear_check_receipts": action_clear_check_receipts,
    "clear_runtime_context": action_clear_runtime_context,
}


# ------------------------------------------------------------------ transitions


def evaluate_event(
    repo: Path,
    machine: dict[str, Any],
    runtime: dict[str, Any],
    trust: dict[str, Any],
    event: str,
    args: dict[str, str],
    dry_run: bool = False,
) -> tuple[bool, str | None, str | None, list[str], str]:
    """Evaluate an event from the current state.

    Returns (accepted, target_state, matched_guard, actions_to_run, detail).
    """
    flat = flatten_states(machine["states"])
    cur = runtime["state"]
    events = effective_events(flat, cur)
    if event not in events:
        return False, None, None, [], f"Event '{event}' is not accepted in state '{cur}'"

    ctx = EvalContext(repo, machine, runtime, trust, args, dry_run=dry_run)
    options = events[event]
    reasons: list[str] = []
    for option in options:
        guard_name = option.get("guard")
        if guard_name:
            guard_fn = GUARDS.get(guard_name)
            if not guard_fn:
                raise RepostateError(f"Unknown guard '{guard_name}' referenced by {cur}:{event}")
            ok, msg = guard_fn(ctx)
            if not ok:
                reasons.append(f"{guard_name}: {msg}")
                continue
            target = resolve_initial_state(flat, option["target"])
            return True, target, guard_name, list(option.get("actions") or []), msg
        target = resolve_initial_state(flat, option["target"])
        return True, target, None, list(option.get("actions") or []), "default transition"
    return False, None, None, [], "; ".join(reasons) or "all guards failed"


def send_event(
    repo: Path,
    event: str,
    args: dict[str, str],
    clusters_dir: Path | None = None,
    workflow: str | None = None,
) -> dict[str, Any]:
    machine = load_machine(repo, clusters_dir=clusters_dir, workflow=workflow)
    trust = load_trust_state()
    ok_ifc, ifc_msg = check_ifc_access(machine, trust, write=True)
    if not ok_ifc:
        raise RepostateError(ifc_msg, exit_code=2)

    runtime = load_runtime_state(repo, machine, workflow=workflow)
    prev_state = runtime["state"]
    accepted, target, guard_name, actions, detail = evaluate_event(
        repo, machine, runtime, trust, event, args, dry_run=False
    )
    if not accepted or not target:
        append_jsonl(
            runtime_dir(repo) / "events.jsonl",
            {
                "ts": utc_now(),
                "workflow": workflow,
                "from": prev_state,
                "event": event,
                "to": None,
                "ok": False,
                "reason": detail,
                "trust": trust.get("integrity"),
            },
        )
        raise RepostateError(f"Transition refused ({prev_state} --{event}--> ?): {detail}", exit_code=1)

    ctx = EvalContext(repo, machine, runtime, trust, args, dry_run=False)
    action_outputs: list[str] = []
    for act_name in actions:
        act_fn = ACTIONS.get(act_name)
        if not act_fn:
            raise RepostateError(f"Unknown action '{act_name}' referenced by {prev_state}:{event}")
        action_outputs.append(f"{act_name}: {act_fn(ctx)}")

    runtime["state"] = target
    save_runtime_state(repo, runtime, workflow=workflow)
    append_jsonl(
        runtime_dir(repo) / "events.jsonl",
        {
            "ts": utc_now(),
            "workflow": workflow,
            "from": prev_state,
            "event": event,
            "to": target,
            "guard": guard_name,
            "actions": action_outputs,
            "ok": True,
            "tree_sha": staged_tree_sha(repo),
            "trust": trust.get("integrity"),
        },
    )
    return {
        "workflow": workflow,
        "from": prev_state,
        "event": event,
        "to": target,
        "guard": guard_name,
        "detail": detail,
        "actions": action_outputs,
        "status": build_status(repo, clusters_dir=clusters_dir, workflow=workflow),
    }


# ------------------------------------------------------------------ status & next


def build_status(
    repo: Path,
    clusters_dir: Path | None = None,
    workflow: str | None = None,
) -> dict[str, Any]:
    machine = load_machine(repo, clusters_dir=clusters_dir, workflow=workflow)
    trust = load_trust_state()
    ok_ifc, ifc_msg = check_ifc_access(machine, trust, write=False)
    if not ok_ifc:
        raise RepostateError(ifc_msg, exit_code=2)

    runtime = load_runtime_state(repo, machine, workflow=workflow)
    flat = flatten_states(machine["states"])
    cur = runtime["state"]
    events = effective_events(flat, cur)
    next_events: list[dict[str, Any]] = []
    for event_name in sorted(events):
        accepted, target, guard_name, actions, detail = evaluate_event(
            repo, machine, runtime, trust, event_name, {}, dry_run=True
        )
        next_events.append(
            {
                "event": event_name,
                "ready": accepted,
                "target": target,
                "guard": guard_name,
                "detail": detail,
                "actions": actions,
            }
        )
    receipts = load_receipts(repo)
    tree = staged_tree_sha(repo)
    has_staged = bool(run_git(repo, "diff", "--cached", "--name-only").stdout.strip())
    receipt_valid = bool(has_staged and tree and (receipts.get("checks") or {}).get(tree, {}).get("passed"))
    return {
        "repo": machine["repo"],
        "cluster": machine["cluster"],
        "workflow": workflow,
        "available_workflows": list_workflows(repo),
        "extends": machine.get("extends"),
        "state": cur,
        "terminal": bool(flat[cur].get("terminal")),
        "branch": current_branch(repo) or "DETACHED",
        "in_worktree": is_linked_worktree(repo),
        "dirty_paths": len(worktree_status_lines(repo)),
        "staged_tree_checked": receipt_valid,
        "trust": {
            "session_id": trust.get("session_id"),
            "integrity": trust.get("integrity"),
            "allowed_target_repo": trust.get("allowed_target_repo"),
            "recall_untrusted": bool(trust.get("recall_untrusted")),
        },
        "read_now": effective_reads(flat, cur),
        "context": runtime.get("context") or {},
        "allowed_events": next_events,
    }


# ------------------------------------------------------------------ cross-cluster bridges


def _resolve_bridge_path(projects_root: Path, raw: str) -> Path:
    p = Path(raw).expanduser()
    if p.is_absolute():
        return p
    return projects_root / p


def evaluate_bridge(repo: Path, bridge: dict[str, Any], trust: dict[str, Any]) -> dict[str, Any]:
    projects_root = repo.parent
    bid = bridge["id"]
    kind = bridge["kind"]
    privacy = bridge.get("privacy", "private")

    if trust.get("integrity") != "trusted" and privacy == "private":
        return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "HIDDEN_UNTRUSTED", "detail": "private bridge hidden in tainted session"}

    if kind == "repo_exists":
        target_dir = _resolve_bridge_path(projects_root, bridge["target_dir"])
        if not target_dir.is_dir():
            return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "NOT_CLONED", "detail": f"missing {target_dir}"}
        dirty = len(worktree_status_lines(target_dir))
        return {
            "id": bid,
            "cluster": bridge.get("cluster", ""),
            "status": "DIRTY" if dirty else "SYNCED",
            "detail": f"{target_dir.name}: {dirty} dirty path(s)" if dirty else f"{target_dir.name}: clean",
        }

    if kind == "json_key_in_markdown":
        src_path = _resolve_bridge_path(projects_root, bridge["source_file"])
        dst_path = _resolve_bridge_path(projects_root, bridge["target_file"])
        if not src_path.is_file() or not dst_path.is_file():
            return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "NOT_CLONED", "detail": "source or target file absent"}
        data = read_json(src_path)
        node: Any = data
        for key in bridge["json_path"]:
            if not isinstance(node, dict) or key not in node:
                return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "DRIFT", "detail": f"missing key {key} in {src_path.name}"}
            node = node[key]
        val = str(node)
        text = dst_path.read_text(encoding="utf-8")
        if val and val in text:
            return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "SYNCED", "detail": f"{val} recorded in {dst_path.name}"}
        return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "DRIFT", "detail": f"{val} not found in {dst_path.name}"}

    if kind == "pending_glob":
        target_dir = _resolve_bridge_path(projects_root, bridge["target_dir"])
        if not target_dir.is_dir():
            return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "NOT_CLONED", "detail": f"missing {target_dir}"}
        matches = list(target_dir.glob(bridge.get("pattern", "*.md")))
        status = f"HANDOFF_PENDING({len(matches)})" if matches else "CLEAR"
        return {"id": bid, "cluster": bridge.get("cluster", ""), "status": status, "detail": f"{len(matches)} matching item(s)"}

    if kind == "marker_absent_or_count":
        src_path = _resolve_bridge_path(projects_root, bridge["source_file"])
        if not src_path.is_file():
            return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "NOT_CLONED", "detail": f"missing {src_path}"}
        text = src_path.read_text(encoding="utf-8")
        hits = re.findall(bridge["pattern"], text, re.IGNORECASE | re.MULTILINE)
        status = f"HANDOFF_PENDING({len(hits)})" if hits else "SYNCED"
        return {"id": bid, "cluster": bridge.get("cluster", ""), "status": status, "detail": f"{len(hits)} open marker(s)"}

    if kind == "handoffs_open":
        if bridge.get("source_file"):
            hf_path = _resolve_bridge_path(projects_root, bridge["source_file"])
            if not hf_path.parent.is_dir():
                return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "NOT_CLONED", "detail": f"missing {hf_path.parent}"}
        else:
            src_repo = _resolve_bridge_path(projects_root, bridge["source_repo"])
            if not src_repo.is_dir():
                return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "NOT_CLONED", "detail": f"missing {src_repo}"}
            hf_path = src_repo / "repostate" / "handoffs.json"
        if not hf_path.is_file():
            return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "SYNCED", "detail": "no handoffs file"}
        data = read_json(hf_path)
        target_filter = bridge.get("target_repo")
        open_items = [
            h
            for h in (data.get("handoffs") or [])
            if h.get("status") == "open" and (not target_filter or h.get("to_repo") == target_filter)
        ]
        status = f"HANDOFF_PENDING({len(open_items)})" if open_items else "SYNCED"
        ids = ", ".join(h.get("id", "?") for h in open_items[:5])
        detail = f"{len(open_items)} open handoff(s)" + (f" [{ids}]" if ids else "")
        return {"id": bid, "cluster": bridge.get("cluster", ""), "status": status, "detail": detail}

    return {"id": bid, "cluster": bridge.get("cluster", ""), "status": "UNKNOWN_KIND", "detail": f"unsupported bridge kind '{kind}'"}


# ------------------------------------------------------------------ repo-local handoffs


def handoffs_file_path(repo: Path) -> Path:
    return repo / "repostate" / "handoffs.json"


def load_handoffs(repo: Path) -> dict[str, Any]:
    path = handoffs_file_path(repo)
    if not path.is_file():
        return {"schema_version": 1, "handoffs": []}
    data = read_json(path)
    data.setdefault("schema_version", 1)
    data.setdefault("handoffs", [])
    return data


def add_handoff(
    repo: Path,
    to_repo: str,
    kind: str,
    summary: str,
    ref: str = "",
    handoff_id: str | None = None,
    clusters_dir: Path | None = None,
) -> dict[str, Any]:
    machine = load_machine(repo, clusters_dir=clusters_dir)
    trust = load_trust_state()
    ok_ifc, ifc_msg = check_ifc_access(machine, trust, write=True)
    if not ok_ifc:
        raise RepostateError(ifc_msg, exit_code=2)
    data = load_handoffs(repo)
    existing_ids = {h.get("id") for h in data["handoffs"]}
    if not handoff_id:
        day = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")
        seq = 1
        while f"{day}-{to_repo}-{seq:02d}" in existing_ids:
            seq += 1
        handoff_id = f"{day}-{to_repo}-{seq:02d}"
    elif handoff_id in existing_ids:
        raise RepostateError(f"Handoff id '{handoff_id}' already exists")
    entry = {
        "id": handoff_id,
        "to_repo": to_repo,
        "kind": kind,
        "summary": summary,
        "ref": ref,
        "status": "open",
        "created_at": utc_now(),
        "resolved_at": None,
        "resolution_note": "",
    }
    data["handoffs"].append(entry)
    write_json(handoffs_file_path(repo), data)
    return entry


def resolve_handoff(
    repo: Path,
    handoff_id: str,
    note: str = "",
    clusters_dir: Path | None = None,
) -> dict[str, Any]:
    machine = load_machine(repo, clusters_dir=clusters_dir)
    trust = load_trust_state()
    ok_ifc, ifc_msg = check_ifc_access(machine, trust, write=True)
    if not ok_ifc:
        raise RepostateError(ifc_msg, exit_code=2)
    data = load_handoffs(repo)
    for entry in data["handoffs"]:
        if entry.get("id") == handoff_id:
            entry["status"] = "resolved"
            entry["resolved_at"] = utc_now()
            entry["resolution_note"] = note
            write_json(handoffs_file_path(repo), data)
            return entry
    raise RepostateError(f"Handoff id '{handoff_id}' not found")


def compute_bridges(repo: Path, cluster_filter: str | None = None) -> list[dict[str, Any]]:
    path = repo / "repostate" / "bridges.json"
    if not path.is_file():
        return []
    trust = load_trust_state()
    config = read_json(path)
    out: list[dict[str, Any]] = []
    for bridge in config.get("bridges") or []:
        if cluster_filter and bridge.get("cluster") != cluster_filter:
            continue
        out.append(evaluate_bridge(repo, bridge, trust))
    return out


# ------------------------------------------------------------------ verification & diagram


def render_snapshot(machine: dict[str, Any]) -> str:
    flat = flatten_states(machine["states"])
    leaves = sorted(s for s in flat if is_leaf_state(flat, s))
    lines = [
        f"# Transition snapshot for {machine['repo']} (cluster: {machine['cluster']})",
        f"initial: {resolve_initial_state(flat, machine['initial'])}",
        "",
    ]
    for state_id in leaves:
        events = effective_events(flat, state_id)
        terminal = " [terminal]" if flat[state_id].get("terminal") else ""
        lines.append(f"[{state_id}]{terminal}")
        for ev in sorted(events):
            parts = []
            for opt in events[ev]:
                g = opt.get("guard")
                t = resolve_initial_state(flat, opt["target"])
                acts = opt.get("actions") or []
                act_s = f" / {','.join(acts)}" if acts else ""
                parts.append(f"[{g}] -> {t}{act_s}" if g else f"-> {t}{act_s}")
            lines.append(f"  {ev}: {' | '.join(parts)}")
    return "\n".join(lines).rstrip() + "\n"


def render_mermaid(machine: dict[str, Any]) -> str:
    flat = flatten_states(machine["states"])
    leaves = sorted(s for s in flat if is_leaf_state(flat, s))
    init = resolve_initial_state(flat, machine["initial"])
    lines = ["stateDiagram-v2", f"  [*] --> {init.replace('.', '_')}"]
    for state_id in leaves:
        src = state_id.replace(".", "_")
        if "." in state_id:
            lines.append(f'  state "{state_id}" as {src}')
        events = effective_events(flat, state_id)
        for ev in sorted(events):
            for opt in events[ev]:
                tgt = resolve_initial_state(flat, opt["target"]).replace(".", "_")
                label = f"{ev} [{opt['guard']}]" if opt.get("guard") else ev
                lines.append(f"  {src} --> {tgt}: {label}")
        if flat[state_id].get("terminal"):
            lines.append(f"  {src} --> [*]")
    return "\n".join(lines) + "\n"


def verify_machine(
    machine: dict[str, Any],
    snapshot_path: Path | None = None,
    write_snapshot: bool = False,
) -> list[str]:
    errors: list[str] = []
    policy = machine.get("policy") or {}
    if policy.get("privacy") and policy["privacy"] not in PRIVACY_LEVELS:
        errors.append(f"invalid policy.privacy '{policy['privacy']}'")
    path_privacy = policy.get("path_privacy")
    if path_privacy is not None:
        if not isinstance(path_privacy, dict):
            errors.append("policy.path_privacy must be an object mapping path prefixes to privacy levels")
        else:
            for pref, lvl in path_privacy.items():
                if lvl not in PRIVACY_LEVELS:
                    errors.append(f"invalid policy.path_privacy['{pref}'] = '{lvl}'")
    if policy.get("visibility") and policy["visibility"] not in VISIBILITY_LEVELS:
        errors.append(f"invalid policy.visibility '{policy['visibility']}'")

    states = machine.get("states")
    if not isinstance(states, dict) or not states:
        return ["machine must define a non-empty 'states' object"]

    try:
        flat = flatten_states(states)
    except RepostateError as exc:
        return [str(exc)]

    initial_raw = machine.get("initial")
    if not initial_raw or initial_raw not in flat:
        errors.append(f"initial state '{initial_raw}' does not exist")
        return errors

    try:
        initial = resolve_initial_state(flat, initial_raw)
    except RepostateError as exc:
        return [str(exc)]

    leaves = {s for s in flat if is_leaf_state(flat, s)}

    # Validate every transition rule, target, guard, and action
    adj: dict[str, set[str]] = {s: set() for s in leaves}
    for state_id, node in flat.items():
        on = node.get("on") or {}
        if not isinstance(on, dict):
            errors.append(f"state '{state_id}': 'on' must be an object")
            continue
        for ev, raw_rule in on.items():
            try:
                opts = normalize_rule(raw_rule)
            except RepostateError as exc:
                errors.append(f"{state_id}:{ev}: {exc}")
                continue
            if not opts:
                errors.append(f"{state_id}:{ev}: empty transition list")
                continue
            for idx, opt in enumerate(opts):
                if not isinstance(opt, dict) or not opt.get("target"):
                    errors.append(f"{state_id}:{ev}[{idx}]: missing target")
                    continue
                if idx < len(opts) - 1 and not opt.get("guard"):
                    errors.append(f"{state_id}:{ev}[{idx}]: non-final option must specify a guard")
                guard = opt.get("guard")
                if guard and guard not in GUARDS:
                    errors.append(f"{state_id}:{ev}: unknown guard '{guard}'")
                for act in opt.get("actions") or []:
                    if act not in ACTIONS:
                        errors.append(f"{state_id}:{ev}: unknown action '{act}'")
                tgt = opt["target"]
                if tgt not in flat:
                    errors.append(f"{state_id}:{ev}: unknown target state '{tgt}'")

    if errors:
        return errors

    # Build leaf adjacency graph including inherited parent transitions
    for leaf in leaves:
        for ev, opts in effective_events(flat, leaf).items():
            for opt in opts:
                adj[leaf].add(resolve_initial_state(flat, opt["target"]))

    # BFS reachability from initial
    reachable: set[str] = {initial}
    queue: deque[str] = deque([initial])
    while queue:
        cur = queue.popleft()
        for nxt in adj[cur]:
            if nxt not in reachable:
                reachable.add(nxt)
                queue.append(nxt)
    for unreachable in sorted(leaves - reachable):
        errors.append(f"unreachable leaf state '{unreachable}' from '{initial}'")

    # Ensure every non-terminal leaf can reach a terminal or explicit pause/blocked state
    sinks = {s for s in leaves if flat[s].get("terminal") or flat[s].get("pause")}
    if sinks:
        rev: dict[str, set[str]] = {s: set() for s in leaves}
        for src, targets in adj.items():
            for tgt in targets:
                rev[tgt].add(src)
        can_finish: set[str] = set(sinks)
        q2: deque[str] = deque(sinks)
        while q2:
            cur = q2.popleft()
            for prev in rev[cur]:
                if prev not in can_finish:
                    can_finish.add(prev)
                    q2.append(prev)
        for trapped in sorted(leaves - can_finish):
            errors.append(f"state '{trapped}' cannot reach any terminal or pause state")

    # Verify IFC invariant sanity
    ok_priv, _ = check_ifc_access(
        {"repo": "__probe__", "policy": {"privacy": "private"}},
        {"integrity": "web_tainted", "allowed_target_repo": "other"},
        write=False,
    )
    if ok_priv:
        errors.append("IFC invariant failure: web_tainted permitted access to non-target private repo")

    if snapshot_path is not None:
        expected = render_snapshot(machine)
        if write_snapshot:
            snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            snapshot_path.write_text(expected, encoding="utf-8")
        elif not snapshot_path.is_file():
            errors.append(f"missing snapshot file {snapshot_path}; run 'repostate verify --write-snapshot'")
        elif snapshot_path.read_text(encoding="utf-8") != expected:
            errors.append(f"stale snapshot file {snapshot_path}; run 'repostate verify --write-snapshot'")

    return errors


# ------------------------------------------------------------------ vendoring for standalone repos


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def vendor_into_repo(
    target_repo: Path,
    cluster_name: str,
    clusters_dir: Path | None = None,
    check_only: bool = False,
    dry_run: bool = False,
    public: bool = False,
) -> tuple[bool, list[str]]:
    """Vendor pinned single-file repostate.py + cluster.json + vendor.json into a standalone repo."""
    engine_src = Path(__file__).resolve()
    source_root = engine_src.parent.parent
    cluster_src = find_cluster_file(source_root, cluster_name, clusters_dir=clusters_dir)

    engine_bytes = engine_src.read_bytes()
    cluster_bytes = cluster_src.read_bytes()
    source_head = run_git(source_root, "rev-parse", "HEAD").stdout.strip() or "unknown"

    dst_dir = target_repo / "repostate"
    dst_engine = dst_dir / "repostate.py"
    dst_cluster = dst_dir / "cluster.json"
    dst_manifest = dst_dir / "vendor.json"

    if public:
        manifest: dict[str, Any] = {
            "schema_version": 1,
            "public": True,
            "engine_version": ENGINE_VERSION,
            "cluster": cluster_name,
            "files": {
                "repostate.py": sha256_bytes(engine_bytes),
                "cluster.json": sha256_bytes(cluster_bytes),
            },
        }
        provenance_tag = f"public, {ENGINE_VERSION}"
    else:
        manifest = {
            "schema_version": 1,
            "upstream": source_root.name,
            "source_commit": source_head,
            "engine_version": ENGINE_VERSION,
            "cluster": cluster_name,
            "files": {
                "repostate.py": sha256_bytes(engine_bytes),
                "cluster.json": sha256_bytes(cluster_bytes),
            },
        }
        provenance_tag = f"{source_root.name}:{source_head[:12]}"

    if check_only:
        drift: list[str] = []
        for name, dst, expected in (
            ("repostate.py", dst_engine, engine_bytes),
            ("cluster.json", dst_cluster, cluster_bytes),
        ):
            if not dst.is_file():
                drift.append(f"missing {dst}")
            elif sha256_bytes(dst.read_bytes()) != sha256_bytes(expected):
                drift.append(f"drifted {name} (expected {sha256_bytes(expected)[:12]})")
        if not dst_manifest.is_file():
            drift.append(f"missing {dst_manifest}")
        else:
            existing = read_json(dst_manifest)
            if existing.get("files") != manifest["files"] or existing.get("cluster") != cluster_name:
                drift.append("drifted vendor.json manifest")
            if public and any(k == "upstream" or k.endswith("_commit") for k in existing):
                drift.append("vendor.json leaks private upstream provenance in public mode")
        return (len(drift) == 0), (drift or [f"vendored repostate current ({cluster_name}, {ENGINE_VERSION})"])

    lines: list[str] = []
    if dry_run:
        lines.append(f"would write {dst_engine} (sha256:{manifest['files']['repostate.py'][:12]})")
        lines.append(f"would write {dst_cluster} (sha256:{manifest['files']['cluster.json'][:12]})")
        lines.append(f"would write {dst_manifest} ({provenance_tag})")
        return True, lines

    dst_dir.mkdir(parents=True, exist_ok=True)
    dst_engine.write_bytes(engine_bytes)
    dst_engine.chmod(0o755)
    dst_cluster.write_bytes(cluster_bytes)
    write_json(dst_manifest, manifest)
    lines.append(f"vendored repostate.py ({ENGINE_VERSION}) + cluster.json ({cluster_name}) into {dst_dir}")
    lines.append(f"recorded provenance in {dst_manifest} ({provenance_tag})")
    return True, lines


# ------------------------------------------------------------------ formatting & CLI


def print_status(st: dict[str, Any]) -> None:
    wf_tag = f" | workflow: {st['workflow']}" if st.get("workflow") else ""
    print(f"repo: {st['repo']} | cluster: {st['cluster']}{wf_tag} | branch: {st['branch']} | worktree: {st['in_worktree']}")
    trust = st["trust"]
    t_parts: list[str] = []
    if trust.get("allowed_target_repo"):
        t_parts.append(f"target: {trust['allowed_target_repo']}")
    priv_scopes = [
        str(s.get("scope") or s.get("repo"))
        for s in (trust.get("private_read_sources") or [])
        if isinstance(s, dict)
    ]
    if priv_scopes:
        t_parts.append(f"private_read: {', '.join(priv_scopes)}")
    t_extra = f" ({'; '.join(t_parts)})" if t_parts else ""
    print(f"trust: {trust['integrity']}{t_extra} | state: {st['state']} | dirty: {st['dirty_paths']} | staged_checked: {st['staged_tree_checked']}")
    if st.get("available_workflows") and not st.get("workflow"):
        print("workflows: " + ", ".join(st["available_workflows"]))
    if st["read_now"]:
        print("read_now: " + ", ".join(st["read_now"]))
    if st["context"]:
        print("context: " + json.dumps(st["context"], sort_keys=True))
    print("allowed_events:")
    if not st["allowed_events"]:
        print("  (none - terminal state)")
    for item in st["allowed_events"]:
        badge = "READY" if item["ready"] else "BLOCKED"
        tgt = f" -> {item['target']}" if item["target"] else ""
        print(f"  [{badge}] {item['event']}{tgt} ({item['detail']})")


def parse_kv_args(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise RepostateError(f"Expected --arg key=value, got '{item}'")
        k, v = item.split("=", 1)
        out[k.strip()] = v
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="repostate", description="Deterministic workflow state machine for repositories.")
    parser.add_argument("--repo", help="Repository path (defaults to current Git repo root)")
    parser.add_argument("--clusters-dir", help="Override directory containing cluster base machines")
    parser.add_argument("--workflow", help="Run against a named domain sub-workflow in repostate/workflows/<name>.json")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_status = sub.add_parser("status", help="Show current state, trust level, reads, and allowed events")
    p_status.add_argument("--json", action="store_true", dest="as_json")

    p_next = sub.add_parser("next", help="Show allowed events and guard diagnostics")
    p_next.add_argument("--json", action="store_true", dest="as_json")

    p_send = sub.add_parser("send", help="Fire a state transition event")
    p_send.add_argument("event", help="Event name (e.g. START, CHECK, COMMIT)")
    p_send.add_argument("--arg", action="append", default=[], help="Key=value argument for guards/actions")
    p_send.add_argument("--json", action="store_true", dest="as_json")

    p_approve = sub.add_parser("approve", help="Record an explicit human approval receipt")
    p_approve.add_argument("--scope", required=True, help="Approval scope (e.g. push, deploy, live-home)")
    p_approve.add_argument("--by", required=True, help="Approver name")
    p_approve.add_argument("--note", default="", help="Optional scope note")

    p_trust = sub.add_parser("trust", help="Inspect or update orthogonal IFC session trust state")
    p_trust_sub = p_trust.add_subparsers(dest="trust_cmd", required=True)
    p_trust_sub.add_parser("status", help="Show current session trust state")
    p_mw = p_trust_sub.add_parser("mark-web", help="Transition session to web_tainted(target_repo)")
    p_mw.add_argument("target_repo", help="Single repo pinned for this web-reading session")
    p_trust_sub.add_parser("mark-outside", help="Transition session to outside_tainted")
    p_trust_sub.add_parser("reset", help="Reset session trust state (for a fresh session)")

    p_handoff = sub.add_parser("handoff", help="Manage repo-local outbound cross-cluster handoff records")
    p_hf_sub = p_handoff.add_subparsers(dest="handoff_cmd", required=True)
    p_hf_add = p_hf_sub.add_parser("add", help="Record an open outbound handoff in repostate/handoffs.json")
    p_hf_add.add_argument("--to", required=True, dest="to_repo", help="Target repository name")
    p_hf_add.add_argument("--kind", required=True, help="Handoff kind (e.g. dossier-fact-sync, scope-decision)")
    p_hf_add.add_argument("--summary", required=True, help="Concise description of what the target repo needs")
    p_hf_add.add_argument("--ref", default="", help="Optional canonical file or commit reference in this repo")
    p_hf_add.add_argument("--id", dest="handoff_id", help="Optional explicit handoff ID")
    p_hf_list = p_hf_sub.add_parser("list", help="List handoffs in repostate/handoffs.json")
    p_hf_list.add_argument("--status", choices=("open", "resolved", "all"), default="open")
    p_hf_list.add_argument("--json", action="store_true", dest="as_json")
    p_hf_res = p_hf_sub.add_parser("resolve", help="Mark an outbound handoff resolved")
    p_hf_res.add_argument("--id", required=True, dest="handoff_id", help="Handoff ID to resolve")
    p_hf_res.add_argument("--note", default="", help="Resolution note or commit reference")

    p_bridge = sub.add_parser("bridge", help="Inspect cross-cluster bridge state")
    p_bridge_sub = p_bridge.add_subparsers(dest="bridge_cmd", required=True)
    p_bs = p_bridge_sub.add_parser("status", help="Compute live bridge state across declared repos")
    p_bs.add_argument("--cluster", help="Filter bridges to a single cluster")
    p_bs.add_argument("--json", action="store_true", dest="as_json")

    p_guard = sub.add_parser("guard", help="Run deterministic hook guards")
    p_guard_sub = p_guard.add_subparsers(dest="guard_cmd", required=True)
    p_gp = p_guard_sub.add_parser("pre-commit", help="Verify staged batch against attribution, privacy, trust, and checks/receipt")
    p_gp.add_argument("--strict-receipt", action="store_true", help="Require a pre-existing check receipt instead of running checks on demand")
    p_gcm = p_guard_sub.add_parser("commit-msg", help="Verify commit message format and absence of agent attribution")
    p_gcm.add_argument("--file", required=True, dest="msg_file", help="Path to commit message file")
    p_ge = p_guard_sub.add_parser("pre-edit", help="Verify IFC trust, worktree policy, and workflow entry before editing a file")
    p_ge.add_argument("--path", required=True, dest="target_path", help="File path about to be edited or written")
    p_gr = p_guard_sub.add_parser("pre-read", help="Verify IFC trust and record private-store reads before reading a file")
    p_gr.add_argument("--path", required=True, dest="target_path", help="File path about to be read")
    p_gw = p_guard_sub.add_parser("pre-web", help="Verify private-read tripwire and auto-mark web_tainted before web access")
    p_gw.add_argument("--target-repo", help="Optional target repo to pin for this web-reading session")
    p_gw.add_argument("--cwd", help="Working directory used to infer target repo (default: current directory)")

    p_pr = sub.add_parser("prompt-route", help="Evaluate deterministic repo/skill routing hints for a user prompt")
    p_pr.add_argument("--text", required=True, help="User prompt text")
    p_pr.add_argument("--cwd", help="Working directory (default: current directory)")
    p_pr.add_argument("--router-config", help="Override path to router.json")

    p_hook = sub.add_parser("hook", help="Harness lifecycle hook adapter reading stdin JSON")
    p_hook.add_argument("harness", choices=("antigravity", "claude", "codex", "pi"), help="Target agent harness")
    p_hook.add_argument("hook_event", choices=("session-start", "pre-tool-use", "prompt-route"), help="Lifecycle hook event")
    p_hook.add_argument("--router-config", help="Override path to router.json")

    p_land = sub.add_parser("land", help="Cleanly pause or abort an active session ('Land the Plane')")
    p_land.add_argument("--pause", help="Record a pause handoff reason")
    p_land.add_argument("--abort", action="store_true", help="Reset transient runtime state to initial")

    p_verify = sub.add_parser("verify", help="Validate machine schema, reachability, guards, workflows, and snapshots")
    p_verify.add_argument("--write-snapshot", action="store_true", help="Write/update snapshot files")

    sub.add_parser("diagram", help="Print a Mermaid stateDiagram-v2 for the resolved machine")

    p_vendor = sub.add_parser("vendor", help="Vendor pinned repostate.py + cluster.json into a standalone repo")
    p_vendor.add_argument("--into", required=True, help="Target repository directory")
    p_vendor.add_argument("--cluster", required=True, help="Cluster base machine name (e.g. engineering)")
    p_vendor.add_argument("--check", action="store_true", help="Verify vendored files match upstream without writing")
    p_vendor.add_argument("--dry-run", action="store_true", help="Show what would be written without modifying disk")
    p_vendor.add_argument("--public", action="store_true", help="Omit private upstream repo/commit provenance from vendor.json")

    ns = parser.parse_args(argv)
    clusters_dir = Path(ns.clusters_dir).resolve() if ns.clusters_dir else None
    workflow = ns.workflow

    try:
        if ns.cmd == "vendor":
            ok, lines = vendor_into_repo(
                Path(ns.into).resolve(),
                ns.cluster,
                clusters_dir=clusters_dir,
                check_only=ns.check,
                dry_run=ns.dry_run,
                public=ns.public,
            )
            stream = sys.stdout if ok else sys.stderr
            for line in lines:
                print(line, file=stream)
            return 0 if ok else 1

        if ns.cmd == "trust":
            if ns.trust_cmd == "reset":
                # A reset belongs to this conversation. Other clients may still
                # be using the old files, especially an ambiguous Rex pane.
                acknowledged = {alias: digest for alias, digest, _ in legacy_session_records(resolve_session_id())}
                if acknowledged:
                    save_trust_state({"integrity": "trusted", "legacy_reset": acknowledged})
                else:
                    session_file_path().unlink(missing_ok=True)
                print("trust: reset to trusted")
                return 0
            trust = load_trust_state()
            if ns.trust_cmd == "status":
                out = dict(trust)
                out["session_file"] = str(session_file_path())
                print(json.dumps(out, indent=2))
                return 0
            if ns.trust_cmd == "mark-web":
                if trust.get("integrity") == "outside_tainted":
                    raise RepostateError("Cannot weaken outside_tainted back to web_tainted in the same session.", exit_code=2)
                ok, msg = guard_pre_web(target_repo=ns.target_repo, clusters_dir=clusters_dir, auto_taint=True)
                if not ok:
                    raise RepostateError(msg, exit_code=2)
                print(f"trust: web_tainted (pinned target: {ns.target_repo}; recall_untrusted=true)")
                return 0
            if ns.trust_cmd == "mark-outside":
                trust["integrity"] = "outside_tainted"
                trust["allowed_target_repo"] = None
                trust["recall_untrusted"] = True
                save_trust_state(trust)
                print("trust: outside_tainted (private stores and direct writes blocked)")
                return 0

        if ns.cmd == "guard" and ns.guard_cmd == "pre-edit":
            ok, msg = guard_pre_edit(Path(ns.target_path), clusters_dir=clusters_dir)
            if not ok:
                print(f"repostate guard pre-edit BLOCKED: {msg}", file=sys.stderr)
                return 2
            print(f"repostate guard pre-edit ok: {msg}")
            return 0

        if ns.cmd == "guard" and ns.guard_cmd == "pre-read":
            ok, msg = guard_pre_read(Path(ns.target_path), clusters_dir=clusters_dir)
            if not ok:
                print(f"repostate guard pre-read BLOCKED: {msg}", file=sys.stderr)
                return 2
            print(f"repostate guard pre-read ok: {msg}")
            return 0

        if ns.cmd == "guard" and ns.guard_cmd == "pre-web":
            cwd = Path(ns.cwd).resolve() if ns.cwd else Path.cwd()
            ok, msg = guard_pre_web(cwd=cwd, target_repo=ns.target_repo, clusters_dir=clusters_dir, auto_taint=True)
            if not ok:
                print(f"repostate guard pre-web BLOCKED: {msg}", file=sys.stderr)
                return 2
            print(f"repostate guard pre-web ok: {msg}")
            return 0

        if ns.cmd == "prompt-route":
            rpath = Path(ns.router_config).resolve() if ns.router_config else None
            cwd = Path(ns.cwd).resolve() if ns.cwd else Path.cwd()
            hints = route_prompt(ns.text, cwd, router_path=rpath, clusters_dir=clusters_dir)
            if hints:
                print("repostate PromptRoute:")
                for line in hints:
                    print(line)
            return 0

        if ns.cmd == "hook":
            # Harnesses send UTF-8 JSON; the locale codec (cp1252 on Windows) would garble paths.
            stdin_text = "" if sys.stdin.isatty() else sys.stdin.buffer.read().decode("utf-8", errors="replace")
            rpath = Path(ns.router_config).resolve() if getattr(ns, "router_config", None) else None
            rc, out, err = handle_harness_hook(
                ns.harness, ns.hook_event, stdin_text, clusters_dir=clusters_dir, router_path=rpath
            )
            observe_local_history(ns.harness, ns.hook_event, stdin_text, rc, out)
            if out:
                sys.stdout.write(out)
            if err:
                sys.stderr.write(err)
            return rc

        repo = find_repo_root(Path(ns.repo) if ns.repo else None)

        if ns.cmd in ("status", "next"):
            st = build_status(repo, clusters_dir=clusters_dir, workflow=workflow)
            if ns.as_json:
                print(json.dumps(st if ns.cmd == "status" else st["allowed_events"], indent=2))
            else:
                print_status(st)
            return 0

        if ns.cmd == "send":
            args = parse_kv_args(ns.arg)
            res = send_event(repo, ns.event, args, clusters_dir=clusters_dir, workflow=workflow)
            if ns.as_json:
                print(json.dumps(res, indent=2))
            else:
                print(f"transition: {res['from']} --({res['event']})--> {res['to']} [{res['detail']}]")
                for line in res["actions"]:
                    print(f"  action: {line}")
                print_status(res["status"])
            return 0

        if ns.cmd == "approve":
            receipts = load_receipts(repo)
            receipts.setdefault("approvals", {})[ns.scope] = {
                "by": ns.by,
                "note": ns.note,
                "head_sha": current_head_sha(repo),
                "tree_sha": staged_tree_sha(repo),
                "recorded_at": utc_now(),
            }
            save_receipts(repo, receipts)
            print(f"approved: scope={ns.scope} by={ns.by}")
            return 0

        if ns.cmd == "handoff":
            if ns.handoff_cmd == "add":
                entry = add_handoff(
                    repo,
                    to_repo=ns.to_repo,
                    kind=ns.kind,
                    summary=ns.summary,
                    ref=ns.ref,
                    handoff_id=ns.handoff_id,
                    clusters_dir=clusters_dir,
                )
                print(f"handoff added: {entry['id']} -> {entry['to_repo']} ({entry['kind']})")
                return 0
            if ns.handoff_cmd == "list":
                data = load_handoffs(repo)
                items = [
                    h for h in data["handoffs"] if ns.status == "all" or h.get("status") == ns.status
                ]
                if ns.as_json:
                    print(json.dumps(items, indent=2))
                else:
                    if not items:
                        print("no handoffs")
                    for h in items:
                        print(f"[{h['status']}] {h['id']} -> {h['to_repo']} ({h['kind']}): {h['summary']}")
                return 0
            if ns.handoff_cmd == "resolve":
                entry = resolve_handoff(repo, ns.handoff_id, note=ns.note, clusters_dir=clusters_dir)
                print(f"handoff resolved: {entry['id']}")
                return 0

        if ns.cmd == "bridge" and ns.bridge_cmd == "status":
            rows = compute_bridges(repo, cluster_filter=ns.cluster)
            if ns.as_json:
                print(json.dumps(rows, indent=2))
            else:
                if not rows:
                    print("no bridges declared")
                for row in rows:
                    print(f"[{row['status']}] {row['id']} ({row['cluster']}): {row['detail']}")
            return 0

        if ns.cmd == "guard" and ns.guard_cmd == "pre-commit":
            machine = load_machine(repo, clusters_dir=clusters_dir)
            trust = load_trust_state()
            runtime = load_runtime_state(repo, machine)
            ctx = EvalContext(repo, machine, runtime, trust, {}, dry_run=False)
            ok, msg = guard_smart_precommit(ctx, strict_receipt=ns.strict_receipt)
            if not ok:
                print(f"repostate guard pre-commit BLOCKED: {msg}", file=sys.stderr)
                return 2
            print(f"repostate guard pre-commit ok: {msg}")
            return 0

        if ns.cmd == "guard" and ns.guard_cmd == "commit-msg":
            machine = load_machine(repo, clusters_dir=clusters_dir)
            scan = bool((machine.get("policy") or {}).get("attribution_scan", True))
            ok, msg = guard_commit_msg(Path(ns.msg_file), attribution_scan=scan)
            if not ok:
                print(f"repostate guard commit-msg BLOCKED: {msg}", file=sys.stderr)
                return 2
            return 0

        if ns.cmd == "land":
            machine = load_machine(repo, clusters_dir=clusters_dir, workflow=workflow)
            runtime = load_runtime_state(repo, machine, workflow=workflow)
            flat = flatten_states(machine["states"])
            if ns.abort:
                runtime["state"] = resolve_initial_state(flat, machine["initial"])
                runtime["context"] = {}
                save_runtime_state(repo, runtime, workflow=workflow)
                print(f"aborted: reset to '{runtime['state']}'")
                return 0
            reason = ns.pause or "paused by operator"
            runtime.setdefault("context", {})["pause_reason"] = reason
            runtime["context"]["paused_branch"] = current_branch(repo)
            if "paused" in flat:
                runtime["state"] = resolve_initial_state(flat, "paused")
            save_runtime_state(repo, runtime, workflow=workflow)
            print(f"landed: state={runtime['state']} branch={current_branch(repo)} reason={reason}")
            return 0

        if ns.cmd == "verify":
            targets: list[tuple[str | None, Path]] = []
            if workflow:
                targets.append((workflow, repo / "repostate" / "workflows" / f"{workflow}.snapshot.txt"))
            else:
                targets.append((None, repo / "repostate" / "snapshot.txt"))
                for wf_name in list_workflows(repo):
                    targets.append((wf_name, repo / "repostate" / "workflows" / f"{wf_name}.snapshot.txt"))

            all_errors: list[str] = []
            for wf_name, snap in targets:
                machine = load_machine(repo, clusters_dir=clusters_dir, workflow=wf_name)
                errs = verify_machine(machine, snapshot_path=snap, write_snapshot=ns.write_snapshot)
                label = f"{machine['repo']}:{wf_name}" if wf_name else machine["repo"]
                for err in errs:
                    all_errors.append(f"{label}: {err}")
            if all_errors:
                for err in all_errors:
                    print(f"ERROR: {err}", file=sys.stderr)
                return 1
            names = [wf or "machine" for wf, _ in targets]
            print(f"ok: {repo.name} verified ({', '.join(names)})")
            return 0

        if ns.cmd == "diagram":
            machine = load_machine(repo, clusters_dir=clusters_dir, workflow=workflow)
            print(render_mermaid(machine), end="")
            return 0

    except RepostateError as exc:
        print(f"repostate: {exc}", file=sys.stderr)
        return exc.exit_code
    return 0


if __name__ == "__main__":
    if os.name == "nt":  # Windows pipes default to the ANSI code page; output carries UTF-8 text
        for _stream in (sys.stdout, sys.stderr):
            _stream.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
