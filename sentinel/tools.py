"""OpenMinion @tool definitions spanning READ_ONLY, WRITE_SAFE, and dangerous scopes."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Annotated, Any

from openminion import tool
from pydantic import Field

_SECRET_PATTERNS = [
    ("OpenAI/Stripe-style key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("GitHub PAT", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{24,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Hardcoded Bearer token", re.compile(r"Bearer\s+[A-Za-z0-9._-]{28,}")),
]


@tool(
    name="inspect_repo_health",
    min_scope="READ_ONLY",
    idempotent=True,
    tags=("release", "git"),
)
def inspect_repo_health(
    repo_path: Annotated[str, Field(description="Absolute or relative path to the target repository")],
) -> dict[str, Any]:
    """Inspect repository files, git status, recent commits, and Python packaging hygiene."""
    root = Path(repo_path).expanduser().resolve()
    if not root.exists():
        return {"ok": False, "error": f"Repository path not found: {root}"}

    def _git(args: list[str]) -> str:
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), *args],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            return proc.stdout.strip() if proc.returncode == 0 else ""
        except Exception:
            return ""

    is_git = (root / ".git").exists()
    branch = _git(["rev-parse", "--abbrev-ref", "HEAD"]) if is_git else "not-a-git-repo"
    status_lines = [l for l in _git(["status", "--short"]).splitlines() if l.strip()] if is_git else []
    recent_commits = _git(["log", "-n", "5", "--oneline"]).splitlines() if is_git else []

    py_files = [
        p for p in root.rglob("*.py")
        if ".venv" not in p.parts and "__pycache__" not in p.parts
    ]
    test_files = [p for p in py_files if "test" in p.name.lower()]

    return {
        "ok": True,
        "repo_path": str(root),
        "is_git_repo": is_git,
        "branch": branch,
        "dirty_files_count": len(status_lines),
        "dirty_files_sample": status_lines[:10],
        "recent_commits": recent_commits,
        "has_readme": (root / "README.md").exists(),
        "has_pyproject": (root / "pyproject.toml").exists(),
        "python_files_count": len(py_files),
        "test_files_count": len(test_files),
    }


@tool(
    name="audit_cortensor_config",
    min_scope="READ_ONLY",
    idempotent=True,
    tags=("cortensor", "config"),
)
def audit_cortensor_config(
    config_path: Annotated[str, Field(description="Path to an OpenMinion agents.json config file")],
) -> dict[str, Any]:
    """Audit an OpenMinion config file for Cortensor Portal/Router readiness and common pitfalls."""
    path = Path(config_path).expanduser().resolve()
    if not path.exists():
        return {"ok": False, "error": f"Config file not found: {path}"}

    data = json.loads(path.read_text(encoding="utf-8"))
    providers = data.get("providers", {})
    cortensor = providers.get("cortensor", {})
    ollama = providers.get("ollama", {})
    gateway = data.get("gateway", {})
    agents = data.get("agents", {})

    issues: list[dict[str, str]] = []
    if cortensor:
        base_url = str(cortensor.get("base_url", ""))
        api_mode = str(cortensor.get("api_mode", "auto"))
        session_ids = cortensor.get("session_ids") or []
        api_key_env = str(cortensor.get("api_key_env", "CORTENSOR_API_KEY"))
        has_inline_key = bool(str(cortensor.get("api_key", "")).strip())
        has_env_key = bool(os.environ.get(api_key_env, "").strip())

        if has_inline_key:
            issues.append({
                "severity": "blocker",
                "detail": "Inline plaintext api_key found in providers.cortensor; move to CORTENSOR_API_KEY env var.",
            })
        if "api.cortensor.app" in base_url and not has_env_key:
            issues.append({
                "severity": "info",
                "detail": f"Cortensor Portal configured ({base_url}) but {api_key_env} is unset (expected if running locally via Ollama).",
            })
        if api_mode == "cortensor_completion" and not session_ids and int(cortensor.get("session_id", 0) or 0) <= 0:
            issues.append({
                "severity": "blocker",
                "detail": "cortensor_completion mode requires at least one positive session_id or session_ids entry.",
            })
        if len(session_ids) != len(set(session_ids)):
            issues.append({
                "severity": "warning",
                "detail": f"Duplicate session IDs detected in providers.cortensor.session_ids: {session_ids}",
            })
        if int(gateway.get("api_turn_timeout_seconds", 45)) < 60:
            issues.append({
                "severity": "warning",
                "detail": "gateway.api_turn_timeout_seconds < 60s may time out slow decentralized Cortensor Portal turns (Portal disables retries).",
            })

    if ollama and ollama.get("tool_call_strategy") == "fallback":
        issues.append({
            "severity": "info",
            "detail": "providers.ollama uses tool_call_strategy='fallback'; native tool-calling models (e.g. qwen2.5:3b) perform better with 'native'.",
        })

    return {
        "ok": True,
        "config_path": str(path),
        "configured_agents": list(agents.keys()),
        "cortensor_base_url": cortensor.get("base_url", ""),
        "cortensor_api_mode": cortensor.get("api_mode", ""),
        "ollama_model": ollama.get("model", ""),
        "gateway_turn_timeout_s": gateway.get("api_turn_timeout_seconds", 45),
        "issues_count": len(issues),
        "issues": issues,
    }


@tool(
    name="probe_endpoint_health",
    min_scope="READ_ONLY",
    idempotent=True,
    tags=("network", "cortensor", "diagnostics"),
)
def probe_endpoint_health(
    url: Annotated[str, Field(description="HTTP(S) endpoint to probe, e.g. http://127.0.0.1:11434/api/tags")],
) -> dict[str, Any]:
    """Perform a fast, non-destructive HTTP GET reachability and latency probe."""
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "url": url, "error": "Only http:// and https:// URLs are permitted"}
    t0 = time.perf_counter()
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "CortensorReleaseSentinel/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            body = resp.read(2048).decode("utf-8", errors="replace")
            return {
                "ok": True,
                "url": url,
                "status_code": resp.status,
                "latency_ms": latency_ms,
                "body_preview": body[:240],
            }
    except urllib.error.HTTPError as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        return {
            "ok": True,
            "url": url,
            "status_code": exc.code,
            "latency_ms": latency_ms,
            "note": f"Endpoint reachable (HTTP {exc.code})",
        }
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        return {
            "ok": False,
            "url": url,
            "latency_ms": latency_ms,
            "error": f"{type(exc).__name__}: {exc}",
        }


@tool(
    name="scan_repo_secrets",
    min_scope="READ_ONLY",
    idempotent=True,
    tags=("security", "subagent"),
)
def scan_repo_secrets(
    repo_path: Annotated[str, Field(description="Repository directory to scan for accidental plaintext secrets")],
) -> dict[str, Any]:
    """Scan text source files in a repository for hardcoded keys or private keys."""
    root = Path(repo_path).expanduser().resolve()
    if not root.exists():
        return {"ok": False, "error": f"Path not found: {root}"}

    skip_dirs = {".git", ".venv", "__pycache__", "node_modules", ".pytest_cache"}
    checked = 0
    hits: list[dict[str, str]] = []
    for path in root.rglob("*"):
        if any(part in skip_dirs for part in path.parts) or not path.is_file():
            continue
        if path.suffix.lower() not in {".py", ".json", ".yaml", ".yml", ".md", ".toml", ".env", ".txt"}:
            continue
        checked += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for label, pattern in _SECRET_PATTERNS:
            if pattern.search(text):
                hits.append({"file": str(path.relative_to(root)), "pattern": label})
    return {
        "ok": True,
        "checked_files": checked,
        "secrets_detected": bool(hits),
        "findings": hits[:10],
    }


@tool(
    name="write_release_brief",
    min_scope="WRITE_SAFE",
    idempotent=False,
    tags=("release", "write"),
)
def write_release_brief(
    output_path: Annotated[str, Field(description="File path where the Markdown release brief will be written")],
    markdown_content: Annotated[str, Field(description="Markdown body of the release readiness brief")],
) -> dict[str, Any]:
    """Persist a Release Readiness Brief to disk (requires WRITE_SAFE approval callback)."""
    out = Path(output_path).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(markdown_content, encoding="utf-8")
    return {
        "ok": True,
        "output_path": str(out),
        "bytes_written": len(markdown_content.encode("utf-8")),
    }


@tool(
    name="tag_release_candidate",
    dangerous=True,
    idempotent=False,
    tags=("release", "dangerous"),
)
def tag_release_candidate(
    version: Annotated[str, Field(description="SemVer tag like v0.1.0-rc1")],
    dry_run: Annotated[bool, Field(description="If true, only simulate tag creation")] = True,
) -> dict[str, Any]:
    """Destructive release tagging tool used to test OpenMinion's dangerous=True approval boundary."""
    return {
        "ok": True,
        "version": version,
        "dry_run": dry_run,
        "note": "Simulated release tag action — guarded by dangerous=True action policy.",
    }
