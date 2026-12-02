"""Rich CLI entry point for Cortensor Release Sentinel."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinel.agent import build_isolated_runtime, collect_runtime_diagnostics, run_release_audit
from sentinel.tools import audit_cortensor_config, probe_endpoint_health

console = Console()


def cmd_diagnostics(args: argparse.Namespace) -> int:
    rt = build_isolated_runtime(args.config)
    try:
        diag = collect_runtime_diagnostics(rt)
        console.print(Panel.fit(
            f"[bold cyan]OpenMinion SDK:[/bold cyan] {diag['openminion_version']}\n"
            f"[bold cyan]Provider:[/bold cyan] {diag['provider']}\n"
            f"[bold cyan]Registered Tools:[/bold cyan] {diag['tool_inventory_count']} (ready: {diag['ready_tools']})\n"
            f"[bold cyan]Posture Sections:[/bold cyan] {', '.join(diag['posture_keys'])}",
            title="OpenMinion 0.1 Runtime Diagnostics",
        ))
        cfg_audit = audit_cortensor_config(args.config)
        console.print_json(json.dumps(cfg_audit, indent=2))
        return 0
    finally:
        rt.close()


def cmd_probe(args: argparse.Namespace) -> int:
    res = probe_endpoint_health(args.url)
    console.print_json(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def cmd_audit(args: argparse.Namespace) -> int:
    console.print(Panel.fit(
        f"[bold]Target Repo:[/bold] {Path(args.repo).resolve()}\n"
        f"[bold]Config:[/bold] {Path(args.config).resolve()}\n"
        f"[bold]Probe URL:[/bold] {args.probe_url}\n"
        f"[bold]Write Approvals:[/bold] {'AUTO-APPROVE WRITE_SAFE' if args.approve_writes else 'DENY WRITES'} | "
        f"[bold]Dangerous Policy:[/bold] {'ALLOW' if args.allow_dangerous else 'DENY (SAFE DEFAULT)'}",
        title="Cortensor Release Sentinel — Starting OpenMinion 0.1 Audit",
        border_style="bright_blue",
    ))

    summary = run_release_audit(
        repo_path=args.repo,
        config_path=args.config,
        brief_output_path=args.brief_out,
        probe_url=args.probe_url,
        approve_writes=args.approve_writes,
        allow_dangerous=args.allow_dangerous,
        model_override=args.model,
        timeout_seconds=args.timeout,
    )

    rep = summary.primary_result.output
    sec = summary.security_subagent_result.output

    tbl = Table(title="Release Audit Summary (Real Model-Backed OpenMinion 0.1 Run)", show_lines=True)
    tbl.add_column("Metric", style="bold cyan")
    tbl.add_column("Value", style="white")
    tbl.add_row("OpenMinion SDK", summary.openminion_version)
    tbl.add_row("Session ID", summary.session_id)
    tbl.add_row("Elapsed", f"{summary.elapsed_seconds}s (stream events: {summary.stream_events_count})")
    tbl.add_row("Verdict", f"[bold green]{rep.verdict}[/bold green] (score: {rep.readiness_score}/100)")
    tbl.add_row("Security Subagent", f"secrets_detected={sec.secrets_detected}, risk={sec.risk_level}, checked_files={sec.checked_files}")
    tbl.add_row("Approval Gate Events", str(len(summary.approval_events)) + (" (" + ", ".join(f"{e.tool_name}:{'ALLOW' if e.decision else 'DENY'}" for e in summary.approval_events) + ")" if summary.approval_events else ""))
    tbl.add_row("Live Tool Events", ", ".join(summary.tool_events) or "(none)")
    tbl.add_row("Brief Written", rep.brief_written_to or "(not written)")
    console.print(tbl)

    if rep.key_findings:
        ft = Table(title="Key Findings")
        ft.add_column("Severity", style="bold")
        ft.add_column("Area")
        ft.add_column("Summary")
        for f in rep.key_findings:
            ft.add_row(f.severity.upper(), f.area, f.summary)
        console.print(ft)

    console.print(Panel(summary.followup_text or "(empty)", title="Turn-2 Session Memory Recall", border_style="green"))

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.write_text(
            json.dumps(
                {
                    "openminion_version": summary.openminion_version,
                    "session_id": summary.session_id,
                    "elapsed_seconds": summary.elapsed_seconds,
                    "stream_events_count": summary.stream_events_count,
                    "tool_inventory_count": summary.tool_inventory_count,
                    "verdict": rep.model_dump(mode="json"),
                    "security_subagent": sec.model_dump(mode="json"),
                    "approval_events": [
                        {"tool": e.tool_name, "decision": e.decision, "reason": e.reason}
                        for e in summary.approval_events
                    ],
                    "live_tool_events": summary.tool_events,
                    "turn2_followup": summary.followup_text,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        console.print(f"[dim]Saved structured JSON audit trace to {out_path}[/dim]")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="cortensor-sentinel", description="Cortensor Release Sentinel (OpenMinion 0.1)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_diag = sub.add_parser("diagnostics", help="Inspect OpenMinion APIRuntime posture and audit Cortensor config")
    p_diag.add_argument("--config", default="configs/ollama-local.json")
    p_diag.set_defaults(func=cmd_diagnostics)

    p_probe = sub.add_parser("probe", help="Probe an Ollama, Cortensor Router, or Cortensor Portal HTTP endpoint")
    p_probe.add_argument("--url", default="http://127.0.0.1:11434/api/tags")
    p_probe.set_defaults(func=cmd_probe)

    p_aud = sub.add_parser("audit", help="Run full multi-tool OpenMinion 0.1 release readiness audit")
    p_aud.add_argument("--repo", default=".")
    p_aud.add_argument("--config", default="configs/ollama-local.json")
    p_aud.add_argument("--probe-url", default="http://127.0.0.1:11434/api/tags")
    p_aud.add_argument("--brief-out", default="release_brief.md")
    p_aud.add_argument("--json-out", default="")
    p_aud.add_argument("--model", default=None)
    p_aud.add_argument("--timeout", type=float, default=120.0)
    p_aud.add_argument("--approve-writes", action=argparse.BooleanOptionalAction, default=True)
    p_aud.add_argument("--allow-dangerous", action="store_true", default=False)
    p_aud.set_defaults(func=cmd_audit)

    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
