"""Triage agent: turns enriched records into severity-ranked findings.

This is the handoff point between the pipeline agents (which only observe
and score) and the response agents (which act). Only findings at or above
`escalate_threshold` get passed on to incident response / GitHub filing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from src.agents.base import BaseAgent
from src.agents.context import WorkflowContext
from src.enrichment.pipeline import EnrichedRecord

SEVERITY_BANDS: list[tuple[float, str]] = [
    (85.0, "critical"),
    (70.0, "high"),
    (40.0, "medium"),
    (0.0, "low"),
]

DEFAULT_ESCALATE_FROM = "high"
_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _severity_for_score(score: float) -> str:
    for threshold, label in SEVERITY_BANDS:
        if score >= threshold:
            return label
    return "low"  # pragma: no cover - SEVERITY_BANDS always bottoms out at 0.0


@dataclass
class TriageFinding:
    record_id: str
    kind: str
    timestamp: datetime
    risk_score: float
    severity: str
    escalate: bool
    reasons: list[str] = field(default_factory=list)
    source_ip: str | None = None


def _build_reasons(item: EnrichedRecord) -> list[str]:
    reasons: list[str] = []
    if item.threat_intel is not None and item.threat_intel.abuse_score >= 50:
        reasons.append(f"threat_intel_abuse_score={item.threat_intel.abuse_score}")
    if item.prompt_risk is not None and item.prompt_risk.label in {"medium", "high"}:
        reasons.append(f"prompt_injection_risk={item.prompt_risk.label}")
    if item.redacted_fields_found:
        unique_labels = sorted(set(item.redacted_fields_found))
        reasons.append(f"sensitive_data_redacted={','.join(unique_labels)}")
    return reasons


class TriageAgent(BaseAgent):
    """Scores each enriched record and flags the ones worth escalating."""

    name = "triage-agent"

    def __init__(self, escalate_from: str = DEFAULT_ESCALATE_FROM) -> None:
        if escalate_from not in _SEVERITY_RANK:
            raise ValueError(f"Unknown severity band: {escalate_from!r}")
        self._escalate_from = escalate_from

    async def run(self, context: WorkflowContext) -> WorkflowContext:
        findings: list[TriageFinding] = []
        for item in context.enriched:
            record = item.record
            source_ip = record.source_ip

            severity = _severity_for_score(item.risk_score)
            finding = TriageFinding(
                record_id=record.record_id,
                kind=record.kind.value,
                timestamp=record.timestamp,
                risk_score=item.risk_score,
                severity=severity,
                escalate=_SEVERITY_RANK[severity] >= _SEVERITY_RANK[self._escalate_from],
                reasons=_build_reasons(item),
                source_ip=source_ip,
            )
            findings.append(finding)

        context.findings = findings
        return context
