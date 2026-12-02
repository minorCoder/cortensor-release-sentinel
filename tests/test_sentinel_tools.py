"""Unit & integration tests for Cortensor Release Sentinel tools, configs, and runtime."""

from __future__ import annotations

import json
from pathlib import Path

from openminion import __version__ as openminion_version

from sentinel.agent import build_isolated_runtime, collect_runtime_diagnostics
from sentinel.schemas import ReleaseAuditReport, ReleaseFinding, SecurityChecklistVerdict
from sentinel.tools import (
    audit_cortensor_config,
    inspect_repo_health,
    scan_repo_secrets,
    tag_release_candidate,
    write_release_brief,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_tool_scopes_and_metadata() -> None:
    assert inspect_repo_health.tool_decl.min_scope == "READ_ONLY"
    assert inspect_repo_health.tool_decl.idempotent is True
    assert write_release_brief.tool_decl.min_scope == "WRITE_SAFE"
    assert write_release_brief.tool_decl.idempotent is False
    assert tag_release_candidate.tool_decl.dangerous is True


def test_inspect_repo_health_on_self() -> None:
    res = inspect_repo_health(str(REPO_ROOT))
    assert res["ok"] is True
    assert res["has_pyproject"] is True
    assert res["python_files_count"] >= 4
    assert res["test_files_count"] >= 2


def test_audit_cortensor_config_detects_pitfalls(tmp_path: Path) -> None:
    bad_cfg = {
        "gateway": {"api_turn_timeout_seconds": 30},
        "agents": {"sentinel": {"provider": "cortensor"}},
        "providers": {
            "cortensor": {
                "api_key": "plaintext-leak-value",
                "api_mode": "cortensor_completion",
                "base_url": "http://127.0.0.1:5010/api/v2/completions",
                "session_id": 0,
                "session_ids": [7, 7],
            }
        },
    }
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(bad_cfg), encoding="utf-8")
    res = audit_cortensor_config(str(p))
    assert res["ok"] is True
    assert res["issues_count"] >= 3
    severities = {i["severity"] for i in res["issues"]}
    assert "blocker" in severities
    assert "warning" in severities


def test_scan_repo_secrets_clean_and_dirty(tmp_path: Path) -> None:
    clean_file = tmp_path / "app.py"
    clean_file.write_text("print('hello cortensor')\n", encoding="utf-8")
    clean = scan_repo_secrets(str(tmp_path))
    assert clean["ok"] is True
    assert clean["secrets_detected"] is False

    dirty_file = tmp_path / "leak.env"
    dirty_file.write_text("KEY=" + "sk-" + "1234567890abcdefghijklmnop\n", encoding="utf-8")
    dirty = scan_repo_secrets(str(tmp_path))
    assert dirty["secrets_detected"] is True
    assert dirty["findings"][0]["file"] == "leak.env"


def test_write_release_brief_and_pydantic_schemas(tmp_path: Path) -> None:
    out = tmp_path / "brief.md"
    res = write_release_brief(str(out), "# Release Brief\nAll checks green.")
    assert res["ok"] is True
    assert out.read_text(encoding="utf-8").startswith("# Release Brief")

    rep = ReleaseAuditReport(
        verdict="GO",
        readiness_score=94,
        repository=str(REPO_ROOT),
        provider_target="ollama/qwen2.5:3b",
        key_findings=[ReleaseFinding(severity="info", area="tests", summary="All tests pass")],
        recommended_actions=["Tag v0.1.0"],
        brief_written_to=str(out),
    )
    assert rep.verdict == "GO"
    sec = SecurityChecklistVerdict(secrets_detected=False, risk_level="low", checked_files=5, notes=[])
    assert sec.risk_level == "low"


def test_openminion_api_runtime_diagnostics(tmp_path: Path) -> None:
    rt = build_isolated_runtime(REPO_ROOT / "configs/ollama-local.json", state_root=tmp_path)
    try:
        diag = collect_runtime_diagnostics(rt)
        assert diag["openminion_version"] == openminion_version
        assert diag["tool_inventory_count"] > 0
        assert isinstance(diag["posture"], dict)
    finally:
        rt.close()
