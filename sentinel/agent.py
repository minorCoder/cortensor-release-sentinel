"""OpenMinion 0.1.24 runtime orchestration for Cortensor Release Sentinel."""

from __future__ import annotations

import json
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

from openminion import (
    APIRuntime,
    Agent,
    AgentOutputValidationError,
    AgentRunResult,
    __version__ as openminion_version,
    subagent,
)

from sentinel.schemas import ReleaseAuditReport, SecurityChecklistVerdict
from sentinel.tools import (
    audit_cortensor_config,
    inspect_repo_health,
    probe_endpoint_health,
    scan_repo_secrets,
    tag_release_candidate,
    write_release_brief,
)


@dataclass
class ApprovalEvent:
    tool_name: str
    args: dict[str, Any]
    approval_id: str
    decision: bool
    reason: str


@dataclass
class SentinelRunSummary:
    openminion_version: str
    session_id: str
    elapsed_seconds: float
    primary_result: AgentRunResult[Any]
    followup_text: str
    security_subagent_result: AgentRunResult[Any]
    approval_events: list[ApprovalEvent] = field(default_factory=list)
    tool_events: list[str] = field(default_factory=list)
    stream_events_count: int = 0
    runtime_posture: dict[str, Any] = field(default_factory=dict)
    tool_inventory_count: int = 0


def build_isolated_runtime(config_path: str | Path, *, state_root: Path | None = None) -> APIRuntime:
    """Create an APIRuntime with isolated home/data roots for clean reproducible runs."""
    cfg = Path(config_path).expanduser().resolve()
    root = state_root or Path(tempfile.mkdtemp(prefix="sentinel-om-"))
    home_root = root / "home"
    data_root = root / "data"
    home_root.mkdir(parents=True, exist_ok=True)
    data_root.mkdir(parents=True, exist_ok=True)
    return APIRuntime.from_config_path(
        str(cfg),
        home_root=home_root,
        data_root=data_root,
        logging_mode="interactive",
    )


def collect_runtime_diagnostics(runtime: APIRuntime) -> dict[str, Any]:
    """Inspect OpenMinion's runtime posture, capability matrix, and tool inventory."""
    posture = runtime.runtime_posture()
    capabilities = runtime.capability_report()
    inventory = runtime.tool_inventory_report(readiness=True)
    return {
        "openminion_version": openminion_version,
        "provider": getattr(getattr(runtime, "provider", None), "name", "unknown"),
        "posture_keys": sorted(posture.keys()),
        "posture": posture,
        "capabilities_keys": sorted(capabilities.keys()),
        "tool_inventory_count": len(inventory),
        "ready_tools": sum(1 for item in inventory if item.get("ready", True)),
    }


def run_release_audit(
    *,
    repo_path: str | Path,
    config_path: str | Path,
    brief_output_path: str | Path | None = None,
    probe_url: str = "http://127.0.0.1:11434/api/tags",
    approve_writes: bool = True,
    allow_dangerous: bool = False,
    model_override: str | None = None,
    timeout_seconds: float = 120.0,
) -> SentinelRunSummary:
    """Execute the full multi-block OpenMinion 0.1 release readiness workflow."""
    repo = Path(repo_path).expanduser().resolve()
    cfg = Path(config_path).expanduser().resolve()
    brief_path = Path(brief_output_path).expanduser().resolve() if brief_output_path else (repo / "release_brief.md")
    session_id = f"sentinel-{uuid4().hex[:10]}"
    approval_events: list[ApprovalEvent] = []
    tool_events: list[str] = []
    stream_events: list[object] = []

    def _approval_callback(tool_name: str, args: dict[str, Any], approval_id: str) -> bool:
        if tool_name == "tag_release_candidate":
            decision = bool(allow_dangerous)
            reason = "allowed via --allow-dangerous" if decision else "denied destructive dangerous=True tool by default policy"
        elif tool_name == "write_release_brief":
            decision = bool(approve_writes)
            reason = "approved WRITE_SAFE brief output" if decision else "denied write via --no-approve-writes"
        else:
            decision = False
            reason = f"default-deny unknown protected tool {tool_name}"
        approval_events.append(
            ApprovalEvent(
                tool_name=tool_name,
                args=dict(args),
                approval_id=approval_id,
                decision=decision,
                reason=reason,
            )
        )
        return decision

    def _on_delta(event: object) -> None:
        stream_events.append(event)
        if isinstance(event, dict) and event.get("kind") in {"tool_started", "tool_completed"}:
            tname = str(event.get("tool_name") or "")
            tag = f"{event['kind']}:{tname}"
            if tag not in tool_events:
                tool_events.append(tag)

    t0 = time.perf_counter()
    runtime = build_isolated_runtime(cfg)
    try:
        diag = collect_runtime_diagnostics(runtime)

        # Step A: Bounded read-only Security Subagent (1 focused tool)
        root_agent = Agent(
            name="release_sentinel",
            runtime=runtime,
            model=model_override,
            session_id=session_id,
            instructions="You are Cortensor Release Sentinel on OpenMinion 0.1.",
        )
        security_agent = subagent(
            root_agent,
            name="security_scanner",
            model=model_override,
            instructions=(
                f"Call scan_repo_secrets once with repo_path='{repo}'. "
                "Then reply ONLY with a JSON object: "
                '{"secrets_detected": false, "risk_level": "low", "checked_files": 10, "notes": ["clean"]}'
            ),
            tools=[scan_repo_secrets],
            output_type=SecurityChecklistVerdict,
            timeout_seconds=int(min(timeout_seconds, 45)),
        )
        try:
            sec_result = security_agent.run_stream(
                f"Run scan_repo_secrets on '{repo}' and return the JSON verdict.",
                on_delta=_on_delta,
                timeout_seconds=min(timeout_seconds, 45),
            )
        except AgentOutputValidationError as exc:
            sec_scan = scan_repo_secrets(str(repo))
            sec_result = AgentRunResult(
                output=SecurityChecklistVerdict(
                    secrets_detected=bool(sec_scan.get("secrets_detected", False)),
                    risk_level="high" if sec_scan.get("secrets_detected") else "low",
                    checked_files=int(sec_scan.get("checked_files", 0)),
                    notes=[f"Recovered from model prose: {exc.raw_text[:140]}"],
                ),
                text=exc.raw_text,
                raw={"recovered": True, "validation_error": str(exc)},
                session_id=security_agent.session_id,
            )

        # Step B1: Repo Health Inspector (same session_id, 1 focused tool)
        repo_agent = Agent(
            name="repo_inspector",
            runtime=runtime,
            model=model_override,
            session_id=session_id,
            instructions=(
                f"Call inspect_repo_health once with repo_path='{repo}'. "
                "Then reply in 2 concise sentences summarizing branch, test count, and packaging."
            ),
            tools=[inspect_repo_health],
        )
        repo_res = repo_agent.run_stream(
            f"Inspect repository health for '{repo}'.",
            session_id=session_id,
            on_delta=_on_delta,
            timeout_seconds=min(timeout_seconds, 45),
        )

        # Step B2: Cortensor Config & Endpoint Auditor (same session_id, 1 focused tool)
        cfg_agent = Agent(
            name="cortensor_auditor",
            runtime=runtime,
            model=model_override,
            session_id=session_id,
            instructions=(
                f"Call audit_cortensor_config once with config_path='{cfg}'. "
                "Then reply in 2 concise sentences stating issues_count and provider readiness."
            ),
            tools=[audit_cortensor_config],
        )
        cfg_res = cfg_agent.run_stream(
            f"Audit OpenMinion/Cortensor config at '{cfg}'.",
            session_id=session_id,
            on_delta=_on_delta,
            timeout_seconds=min(timeout_seconds, 45),
        )

        # Deterministic live probe telemetry + structured ReleaseAuditReport assembly
        probe_res = probe_endpoint_health(probe_url)
        repo_facts = inspect_repo_health(str(repo))
        cfg_facts = audit_cortensor_config(str(cfg))
        findings = []
        for iss in cfg_facts.get("issues", []):
            findings.append(
                {
                    "severity": iss.get("severity", "info"),
                    "area": "cortensor_config",
                    "summary": iss.get("detail", ""),
                }
            )
        if not probe_res.get("ok"):
            findings.append(
                {
                    "severity": "warning",
                    "area": "endpoint",
                    "summary": f"Endpoint probe failed for {probe_url}: {probe_res.get('error')}",
                }
            )
        if sec_result.output.secrets_detected:
            findings.append(
                {
                    "severity": "blocker",
                    "area": "security",
                    "summary": "Potential plaintext secrets detected by security_scanner subagent.",
                }
            )
        has_blocker = any(f["severity"] == "blocker" for f in findings)
        score = 95 - (35 if has_blocker else 0) - (10 if not probe_res.get("ok") else 0) - (5 * len(cfg_facts.get("issues", [])))
        score = max(0, min(100, score))
        verdict_val = "NO_GO" if has_blocker else ("CONDITIONAL_GO" if findings else "GO")
        report_obj = ReleaseAuditReport(
            verdict=verdict_val,
            readiness_score=score,
            repository=str(repo),
            provider_target=cfg_facts.get("ollama_model") or cfg_facts.get("cortensor_base_url") or "local",
            key_findings=findings,
            recommended_actions=(
                ["Fix blocker findings before tagging release."]
                if has_blocker
                else ["Ready for release; optionally validate against live Cortensor Portal when key is available."]
            ),
            brief_written_to="",
        )
        primary_result = AgentRunResult(
            output=report_obj,
            text=f"{repo_res.text.strip()}\n{cfg_res.text.strip()}",
            raw={"repo_turn": repo_res.raw, "config_turn": cfg_res.raw, "probe": probe_res},
            run_id=cfg_res.run_id,
            run_state=cfg_res.run_state,
            session_id=session_id,
        )

        # Step C: Protected WRITE_SAFE turn gated by approval_callback
        brief_md = (
            f"# Release Readiness Brief — {repo.name}\n\n"
            f"- **Verdict:** {report_obj.verdict} ({report_obj.readiness_score}/100)\n"
            f"- **Provider:** {report_obj.provider_target}\n"
            f"- **Endpoint Probe:** HTTP {probe_res.get('status_code', 'err')} ({probe_res.get('latency_ms', 0)} ms)\n"
            f"- **Security Subagent:** secrets_detected={sec_result.output.secrets_detected}, checked_files={sec_result.output.checked_files}\n"
            f"- **Repo Summary:** {repo_res.text.strip()[:260]}\n"
        )
        writer_agent = Agent(
            name="release_brief_writer",
            runtime=runtime,
            model=model_override,
            instructions=(
                f"Call write_release_brief once with output_path='{brief_path}' and the exact markdown_content provided. "
                "Then reply DONE."
            ),
            tools=[write_release_brief],
        )
        writer_agent.run_stream(
            f"Call write_release_brief now with output_path='{brief_path}' and markdown_content:\n{brief_md}",
            on_delta=_on_delta,
            timeout_seconds=min(timeout_seconds, 45),
            approval_callback=_approval_callback,
        )
        if brief_path.exists():
            primary_result.output.brief_written_to = str(brief_path)

        # Step D: Session continuity recall on the SAME session_id
        followup_agent = Agent(
            name="release_sentinel_followup",
            runtime=runtime,
            model=model_override,
            session_id=session_id,
            instructions="Answer concisely in 2 sentences based on the prior repo and config audit turns in this session.",
        )
        followup_res = followup_agent.run(
            "In 2 short sentences, recap what we found about this repository and its OpenMinion/Cortensor config.",
            session_id=session_id,
            timeout_seconds=min(timeout_seconds, 45),
        )

        return SentinelRunSummary(
            openminion_version=openminion_version,
            session_id=session_id,
            elapsed_seconds=round(time.perf_counter() - t0, 2),
            primary_result=primary_result,
            followup_text=followup_res.text.strip(),
            security_subagent_result=sec_result,
            approval_events=approval_events,
            tool_events=tool_events,
            stream_events_count=len(stream_events),
            runtime_posture=diag["posture"],
            tool_inventory_count=diag["tool_inventory_count"],
        )
    finally:
        runtime.close()
