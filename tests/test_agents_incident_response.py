from __future__ import annotations

from datetime import UTC, datetime

import pytest

from src.agents.context import WorkflowContext
from src.agents.incident_response import IncidentResponseAgent
from src.agents.triage import TriageFinding


def _finding(**overrides) -> TriageFinding:
    defaults = dict(
        record_id="rec-1",
        kind="llm_interaction",
        timestamp=datetime(2026, 9, 1, tzinfo=UTC),
        risk_score=80.0,
        severity="high",
        escalate=True,
        reasons=["prompt_injection_risk=high"],
        source_ip="203.0.113.5",
    )
    defaults.update(overrides)
    return TriageFinding(**defaults)


@pytest.mark.asyncio
async def test_incident_response_agent_only_drafts_escalated_findings():
    context = WorkflowContext()
    context.findings = [
        _finding(record_id="escalated", escalate=True),
        _finding(record_id="not-escalated", escalate=False),
    ]

    context = await IncidentResponseAgent().run(context)

    assert len(context.incident_drafts) == 1
    assert context.incident_drafts[0].record_id == "escalated"


@pytest.mark.asyncio
async def test_incident_draft_contains_key_fields():
    context = WorkflowContext()
    context.findings = [_finding()]

    context = await IncidentResponseAgent().run(context)
    [draft] = context.incident_drafts

    assert "rec-1" in draft.title
    assert "HIGH" in draft.title
    assert "prompt_injection_risk=high" in draft.body
    assert "203.0.113.5" in draft.body
    assert draft.dedupe_label == "finding:rec-1"
    assert "severity:high" in draft.labels


@pytest.mark.asyncio
async def test_incident_draft_network_kind_uses_network_remediation():
    context = WorkflowContext()
    context.findings = [_finding(kind="network_payload", source_ip="45.142.120.11")]

    context = await IncidentResponseAgent().run(context)
    [draft] = context.incident_drafts

    assert "blocklisted" in draft.body
