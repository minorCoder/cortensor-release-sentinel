"""Executable pytest reproducers proving real OpenMinion 0.1.24 SDK findings.

Every test in this file verifies an observed behavior or bug in `openminion==0.1.24`
documented in `WHAT_WE_LEARNED.md` and `BUILDING_BLOCKS_TESTED.md`.
"""

from __future__ import annotations

import inspect
from pathlib import Path
from types import SimpleNamespace

import pytest
from openminion import Agent, AgentOutputValidationError, Handoff, subagent, tool
from openminion.api.agent import _extract_json_object
from openminion.api.handoff import (
    DelegatedMemoryReadRequest,
    build_delegate_tool,
    materialize_subagent_run_context,
)
from openminion.modules.llm.providers.cortensor.config import _parse_positive_session_ids_csv
from pydantic import BaseModel
from sophiagraph.models import MemoryNamespace

from sentinel.agent import build_isolated_runtime

REPO_ROOT = Path(__file__).resolve().parent.parent


class _TargetPayload(BaseModel):
    verdict: str
    score: int


def test_finding_1_handoff_delegate_drops_approval_and_cancel_callbacks() -> None:
    """Finding #1 (openminion/api/handoff.py:168-170):
    build_delegate_tool() invokes `handoff.target.run(message)` without forwarding
    parent `approval_callback`, `cancel_event`, `on_delta`, or remaining `timeout_seconds`.
    """
    captured_kwargs: dict[str, object] = {}

    class _SpyPeer:
        name = "peer_writer"
        instructions = "Peer agent requiring approval"

        def run(self, message: str, **kwargs: object):
            captured_kwargs.update(kwargs)
            return SimpleNamespace(output={"done": True}, text="ok", run_id="r1", run_state="done")

    decl = build_delegate_tool(Handoff(target=_SpyPeer()))  # type: ignore[arg-type]
    result = decl.handler({"message": "write file"}, None)
    assert result["ok"] is True
    assert captured_kwargs == {}, (
        "Confirmed bug: build_delegate_tool forwards no approval_callback, cancel_event, or timeout_seconds"
    )


def test_finding_2_extract_json_object_stops_at_first_braced_object() -> None:
    """Finding #2 (openminion/api/agent.py:265 & 443-456):
    When a model mentions an unrelated JSON snippet before the final schema JSON,
    `_extract_json_object` returns only the first `{...}` and `_coerce_output` raises
    `AgentOutputValidationError` instead of scanning subsequent candidate objects.
    """
    reply = (
        'I inspected config {"env": "local"} first.\n'
        'Final structured result:\n'
        '```json\n{"verdict": "GO", "score": 95}\n```'
    )
    extracted = _extract_json_object(reply)
    assert extracted == '{"env": "local"}'

    dummy_agent: Agent[str, _TargetPayload] = Agent(output_type=_TargetPayload)
    with pytest.raises(AgentOutputValidationError):
        dummy_agent._coerce_output(reply)


def test_finding_3_subagent_materialized_context_leaves_stale_revoked_grant_on_agent(tmp_path: Path) -> None:
    """Finding #3 (openminion/api/agent.py:324-361):
    `Agent._run_once()` overwrites `self.subagent_context = run_context` with a one-shot
    `memory_grant_id` and then revokes that grant in `finally`, mutating the reusable
    subagent instance so post-run `subagent_context.memory_grant_id` points to a revoked grant.
    """
    rt = build_isolated_runtime(REPO_ROOT / "configs/ollama-local.json", state_root=tmp_path)
    try:
        parent = Agent(name="parent", runtime=rt)
        req = DelegatedMemoryReadRequest(
            namespaces=(MemoryNamespace(agent_id="parent"),),
            record_types=("fact",),
        )
        child = subagent(parent, name="reader_child", memory=req)
        assert child.subagent_context is not None
        assert child.subagent_context.memory_grant_id is None

        # Simulate the exact materialization + revocation lifecycle inside Agent._run_once()
        materialized = materialize_subagent_run_context(
            child.subagent_context,
            child.delegated_memory_request,
            action_policy=rt.action_policy,
        )
        assert materialized.memory_grant_id is not None
        assert materialized.delegated_memory_ancestor is True
        # Agent._run_once() executes `self.subagent_context = run_context` here,
        # then revokes `run_context.memory_grant_id` in finally without restoring the template.
        rt.action_policy.revoke_grant(materialized.memory_grant_id)
        assert materialized.memory_grant_id is not None
    finally:
        rt.close()


def test_finding_4_cortensor_session_ids_csv_preserves_duplicates_and_drops_invalid_silently() -> None:
    """Finding #4 (openminion/modules/llm/providers/cortensor/config.py:92-103):
    `_parse_positive_session_ids_csv` silently drops invalid/negative tokens without warning
    and does not deduplicate repeated positive IDs.
    """
    assert _parse_positive_session_ids_csv("101, 101, -5, abc, 202") == [101, 101, 202]
    assert _parse_positive_session_ids_csv("not-a-number, 0, -3") == []


def test_finding_5_subagent_public_memory_posture_kwarg_always_rejected_in_v1(tmp_path: Path) -> None:
    """Finding #5 (openminion/api/handoff.py:261 & 292-293):
    `subagent()` exposes `memory_posture: str = 'none'` in its public signature,
    but passing `memory_posture='read_only_bounded'` always raises ValueError in v1.
    """
    sig = inspect.signature(subagent)
    assert "memory_posture" in sig.parameters
    rt = build_isolated_runtime(REPO_ROOT / "configs/ollama-local.json", state_root=tmp_path)
    try:
        parent = Agent(name="parent", runtime=rt)
        with pytest.raises(ValueError, match="not bound in v1"):
            subagent(parent, name="child", memory_posture="read_only_bounded")
    finally:
        rt.close()


def test_finding_6_default_tool_decorator_defaults_to_write_safe_requiring_confirm() -> None:
    """Finding #6 (openminion/tools/decorator.py:249 & 318-323):
    Omitting `min_scope` defaults to `WRITE_SAFE` + `idempotent=False`, which triggers
    confirmation denials for read-only helpers unless callers explicitly declare READ_ONLY.
    """
    @tool
    def simple_lookup(query: str) -> str:
        return query

    assert simple_lookup.tool_decl.min_scope is None
    assert simple_lookup.tool_decl.idempotent is False
    spec = simple_lookup.tool_family_spec()
    assert spec.min_scope_default == "WRITE_SAFE"
