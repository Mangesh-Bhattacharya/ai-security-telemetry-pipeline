"""Shared state passed between agents in a workflow run.

Each agent reads what it needs off `WorkflowContext` and writes its own
output back onto it — a lightweight chain-of-responsibility instead of a
message bus, so the whole workflow stays inspectable as one object.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from src.analytics.aggregate import RiskSummary
from src.enrichment.pipeline import EnrichedRecord
from src.ingestion.schemas import TelemetryRecord


@dataclass
class AgentStepLog:
    agent_name: str
    started_at: datetime
    finished_at: datetime
    status: str  # ok | error
    detail: str
    error: str | None = None

    @property
    def duration_seconds(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()


@dataclass
class WorkflowContext:
    """Accumulated state for one run of the agent workflow."""

    input_path: str | None = None
    initial_records: list[dict[str, Any]] | None = None
    report_path: str = "reports/agent_dashboard.html"

    raw_records: list[TelemetryRecord] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    enriched: list[EnrichedRecord] = field(default_factory=list)
    summary: RiskSummary | None = None
    generated_report_path: Path | None = None

    findings: list[Any] = field(default_factory=list)
    incident_drafts: list[Any] = field(default_factory=list)
    issue_results: list[Any] = field(default_factory=list)

    step_log: list[AgentStepLog] = field(default_factory=list)

    @property
    def succeeded(self) -> bool:
        return all(step.status == "ok" for step in self.step_log)
