# Cortensor Release Sentinel

> **Cortensor Hackathon #5 Submission** — A local-first, tool-using **Release Readiness & Cortensor Config Diagnostics Agent** built on the **OpenMinion 0.1 Python SDK (`openminion==0.1.24`)**, paired with an executable SDK building-block audit & bug reproducer suite.

## Why This Matters for Cortensor Builders

Shipping agents on decentralized inference (Cortensor Portal / Router) introduces operational failure modes that don't exist in centralized toy demos: non-retrying Portal timeouts, invalid or duplicate Cortensor session IDs, accidentally committed API keys, missing approval gates on write/destructive tools, and brittle structured JSON parsing on smaller open-weight models.

**Cortensor Release Sentinel** gives Cortensor & OpenMinion builders a repeatable, reproducible CLI + Python agent workflow that:
1. Audits any repository's release health (`git`, tests, packaging) and scans for accidental plaintext secrets via a **bounded read-only `subagent()`**.
2. Audits OpenMinion `agents.json` configurations for **Cortensor Portal / Router readiness** (plaintext keys, missing/duplicate `session_ids`, `api_turn_timeout_seconds` too low for non-retrying decentralized turns, Ollama tool strategy).
3. Probes live inference endpoints (local Ollama, Cortensor Router `:5010`/`:8080`, or Cortensor Portal `api.cortensor.app/v1`) and inspects **`APIRuntime` diagnostics** (`runtime_posture()`, `capability_report()`, `tool_inventory_report(readiness=True)`).
4. Enforces OpenMinion's **Action Policy permission boundary** (`READ_ONLY` auto-run vs `WRITE_SAFE` `write_release_brief` approved via `approval_callback` vs `dangerous=True` `tag_release_candidate` denied by default).
5. Executes a **Turn-2 session memory follow-up** on the same `session_id` to verify multi-turn context continuity.

---

## OpenMinion 0.1 SDK Workflow

```text
APIRuntime.from_config_path(config, home_root=..., data_root=...)
  ├── Diagnostics: runtime_posture() + capability_report() + tool_inventory_report(readiness=True)
  ├── Bounded Subagent: subagent(primary, tools=[scan_repo_secrets], output_type=SecurityChecklistVerdict)
  ├── Primary Agent: Agent.run_stream(on_delta=..., approval_callback=..., output_type=ReleaseAuditReport)
  │     ├── [READ_ONLY]  inspect_repo_health(repo_path)
  │     ├── [READ_ONLY]  audit_cortensor_config(config_path)
  │     ├── [READ_ONLY]  probe_endpoint_health(url)
  │     ├── [WRITE_SAFE] write_release_brief(path, md)   <-- gated by approval_callback (ALLOW)
  │     └── [DANGEROUS]  tag_release_candidate(ver)      <-- gated by approval_callback (DENY by default)
  └── Session Continuity (Turn 2 on same session_id): concise audit summary recall
```

---

## Quick Start (Reproducible Local Real-Model Run — $0 Cost)

### Prerequisites
- Python **3.11+**
- A real model backend supported by OpenMinion 0.1:
  - **Local (zero API key, recommended for quick repro):** [Ollama](https://ollama.com) with `ollama pull qwen2.5:3b`
  - **Cortensor Portal (optional):** set `export CORTENSOR_API_KEY=...` and use `configs/cortensor-portal.json`
  - **Cortensor Router direct (optional):** point `configs/cortensor-router.json` at your router `:5010/api/v2/completions`

### Setup & Run
```bash
git clone https://github.com/minorCoder/cortensor-release-sentinel.git
cd cortensor-release-sentinel

python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Run all unit tests + executable OpenMinion 0.1.24 SDK finding reproducers
pytest -v

# 2. Inspect OpenMinion APIRuntime posture & audit Cortensor config
python -m sentinel.cli diagnostics --config configs/ollama-local.json

# 3. Run the full real-model-backed Release Readiness Audit (requires Ollama qwen2.5:3b)
python -m sentinel.cli audit \
  --repo . \
  --config configs/ollama-local.json \
  --probe-url http://127.0.0.1:11434/api/tags \
  --brief-out release_brief.md \
  --json-out audit_trace.json
```

To run against **Cortensor Portal** or a **Cortensor Router** node, swap `--config`:
```bash
export CORTENSOR_API_KEY="your-key"
python -m sentinel.cli audit --repo . --config configs/cortensor-portal.json --probe-url https://api.cortensor.app/v1
```

---

## Required Hackathon Notes

- **Building Blocks Tested:** See [`BUILDING_BLOCKS_TESTED.md`](BUILDING_BLOCKS_TESTED.md) for the complete 9-block evaluation table (Agent Execution, Models/Providers, Tools, Permissions, Sessions, Delegation, Memory, Diagnostics, Reproducibility).
- **What We Learned & Reproducible SDK Findings:** See [`WHAT_WE_LEARNED.md`](WHAT_WE_LEARNED.md) and executable reproducers in [`tests/test_sdk_findings.py`](tests/test_sdk_findings.py) covering 3 code-verified SDK bugs (`Handoff` callback loss, `_extract_json_object` first-brace short-circuit, `subagent_context` in-place revoked-grant mutation) plus 3 Cortensor/DX ergonomics findings.

---

## Demo Video

- Direct 720p Narrated Demo Video: `https://cdn.jsdelivr.net/gh/minorCoder/cortensor-release-sentinel@main/cortensor-sentinel-demo.mp4`
