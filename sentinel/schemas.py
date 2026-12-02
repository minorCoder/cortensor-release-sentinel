"""Typed Pydantic v2 contracts for Cortensor Release Sentinel."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ReleaseFinding(BaseModel):
    severity: Literal["blocker", "warning", "info"]
    area: str = Field(description="Subsystem: git, tests, cortensor_config, endpoint, or sdk")
    summary: str = Field(description="Concise actionable description")


class ReleaseAuditReport(BaseModel):
    """Structured final verdict returned by the primary Sentinel Agent."""

    verdict: Literal["GO", "CONDITIONAL_GO", "NO_GO"]
    readiness_score: int = Field(ge=0, le=100)
    repository: str
    provider_target: str
    key_findings: list[ReleaseFinding] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    brief_written_to: str = Field(default="", description="Path of written brief if approved")


class SecurityChecklistVerdict(BaseModel):
    """Bounded read-only verdict returned by the delegated Security Subagent."""

    secrets_detected: bool
    risk_level: Literal["low", "medium", "high"]
    checked_files: int = Field(ge=0)
    notes: list[str] = Field(default_factory=list)
