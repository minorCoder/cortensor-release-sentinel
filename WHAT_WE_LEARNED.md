# What We Learned — Actionable Engineering Feedback on OpenMinion 0.1.24

All findings below were verified directly against `openminion==0.1.24` source code and are backed by executable pytest reproducers in [`tests/test_sdk_findings.py`](tests/test_sdk_findings.py) (`pytest -v`).

---

## 1. High-Impact Bugs (with Repros & Suggested Fixes)

### Bug #1: `Handoff` delegate tool drops parent `approval_callback`, `cancel_event`, `on_delta`, and remaining timeout
- **Location:** `openminion/api/handoff.py:168-170`
- **Minimal Repro:** `pytest tests/test_sdk_findings.py::test_finding_1_handoff_delegate_drops_approval_and_cancel_callbacks`
- **Expected:** When a parent `Agent` invokes `run(..., approval_callback=cb, cancel_event=ev, timeout_seconds=60)` and delegates via `Handoff`, the peer agent should inherit the caller's `approval_callback`, `cancel_event`, progress callback, and bounded remaining timeout.
- **Actual:** `build_delegate_tool()` executes `handoff.target.run(message)` with zero keyword arguments. Any `WRITE_SAFE` or `dangerous=True` tool inside a delegated peer has no approval handler attached and fails/denies silently instead of prompting the caller.
- **Suggested Fix:** Bind active turn execution context (`ContextVar` carrying `approval_callback`, `cancel_event`, `on_delta`, and deadline) inside `Agent._run_once()`, and read it inside `build_delegate_tool`'s `_handler_fn` when invoking `handoff.target.run(...)`.

### Bug #2: `Agent._coerce_output()` / `_extract_json_object()` stops at the first `{...}` span in prose
- **Location:** `openminion/api/agent.py:265` and `openminion/api/agent.py:443-456`
- **Minimal Repro:** `pytest tests/test_sdk_findings.py::test_finding_2_extract_json_object_stops_at_first_braced_object`
- **Expected:** When a model writes explanatory text containing an earlier JSON snippet (e.g., `I checked {"env": "local"}. Result: ```json {"verdict": "GO", "score": 95} ``` `), `_coerce_output()` should find and validate the matching JSON block.
- **Actual:** `_extract_json_object()` returns only the first balanced `{...}` dict (`{"env": "local"}`). Validation fails immediately with `AgentOutputValidationError`, ignoring valid JSON blocks later in the response.
- **Suggested Fix:** Prioritize fenced ` ```json ... ``` ` blocks first, then iterate over all balanced `{...}` spans (trying the last span or testing each against `output_type.model_validate_json`) before raising `AgentOutputValidationError`.

### Bug #3: `Agent._run_once()` mutates `self.subagent_context` in-place with a revoked one-shot `memory_grant_id`
- **Location:** `openminion/api/agent.py:324-361`
- **Minimal Repro:** `pytest tests/test_sdk_findings.py::test_finding_3_subagent_materialized_context_leaves_stale_revoked_grant_on_agent`
- **Expected:** `child.subagent_context` should remain an immutable template across calls, while each turn passes its ephemeral `run_context` locally to `runtime.run_turn(...)` and revokes the grant in `finally`.
- **Actual:** Line 329 assigns `self.subagent_context = run_context`, then line 361 revokes `delegated_grant_id` in `finally` without restoring the template — leaving `child.subagent_context.memory_grant_id` pointing to a revoked grant and permanently flipping `delegated_memory_ancestor=True`.
- **Suggested Fix:** Pass `run_context` only as a local variable to `runtime.run_turn(trusted_subagent_context=run_context)` without overwriting `self.subagent_context`.

---

## 2. Cortensor & Provider Ergonomics Findings

### Finding #4: `CORTENSOR_SESSION_IDS` parser silently drops invalid values and keeps duplicates
- **Location:** `openminion/modules/llm/providers/cortensor/config.py:92-103`
- **Minimal Repro:** `pytest tests/test_sdk_findings.py::test_finding_4_cortensor_session_ids_csv_preserves_duplicates_and_drops_invalid_silently`
- **Impact:** Passing `CORTENSOR_SESSION_IDS="101,101,-5,abc"` produces `[101, 101]` with no warning; passing all-invalid values silently falls back to `provider_config.session_ids`, masking misconfigurations in Cortensor Router deployments.
- **Suggestion:** Deduplicate while preserving order (`dict.fromkeys`), and emit a structured config warning (or validation error in strict mode) when non-integer or `<= 0` session IDs are ignored.

### Finding #5: `subagent()` exposes `memory_posture` / `memory_grant_id` kwargs that unconditionally fail in v1
- **Location:** `openminion/api/handoff.py:261-293`
- **Minimal Repro:** `pytest tests/test_sdk_findings.py::test_finding_5_subagent_public_memory_posture_kwarg_always_rejected_in_v1`
- **Suggestion:** Either hide/deprecate `memory_posture` and `memory_grant_id` from the public `subagent()` signature until v2 binding ships, or document clearly in the docstring that callers should pass `memory=DelegatedMemoryReadRequest(...)` instead.

### Finding #6: Default `@tool` scope (`WRITE_SAFE`) + Cortensor Portal `max_retries=0` DX friction
- **Locations:** `openminion/tools/decorator.py:249`, `openminion/modules/llm/providers/bridge.py:176`, `openminion/api/agent.py:340-346`
- **Minimal Repro:** `pytest tests/test_sdk_findings.py::test_finding_6_default_tool_decorator_defaults_to_write_safe_requiring_confirm`
- **Suggestions:**
  1. Surface `_policy_facts` (e.g. `scope`, `dangerous`, `reason`) in an optional 4th argument or structured `ApprovalRequest` passed to `approval_callback` so CLI/UI apps can clearly distinguish `WRITE_SAFE` vs `dangerous=True`.
  2. For `cortensor-portal`, allow an explicit opt-in retry setting for read-only / idempotent turns (e.g. `allow_idempotent_retries: bool = False`) so builders can handle transient decentralized Portal timeouts safely without risking duplicate side effects.
  3. Add a lightweight `--path` flag to `openminion config init` and default `process_mode="in_process"` for programmatic `APIRuntime.from_config_path()` SDK usage to avoid unintended daemon spawns in CI/tests.

### Finding #7: Live-Run Observations on `BrainRunner` Budget, Plan Policy & Console Prefix
During live real-model execution (`ollama/qwen2.5:1.5b` on `openminion==0.1.24`), we observed three runtime behaviors that materially impact small open-weight and decentralized models:
1. **`complex_request_plan_policy="balanced"` intercepts numbered developer prompts:** Multi-step numbered instructions triggered OpenMinion's clarification planner instead of executing registered tools until `runtime.complex_request_plan_policy` was explicitly set to `"off"`.
2. **`BrainRunner` budget ignores `runtime.agent_loop_max_steps`:** Even with `agent_loop_max_steps: 5`, streaming telemetry emitted `{'kind': 'budget_event', 'event_type': 'budget.allocated', 'soft_cap': 24, 'effective_max_iterations': 24}`, allowing multi-tool prompts on smaller models to loop until `TurnTimeoutError`.
3. **Agent name prefix in `raw["body"]`:** Console-channel turns prepend `"<agent_name>: "` (e.g., `"sentinel: ..."`) to `raw["body"]`, breaking direct `BaseModel.model_validate_json(reply_text)` inside `Agent._coerce_output()` unless the fallback JSON extractor rescues it.

