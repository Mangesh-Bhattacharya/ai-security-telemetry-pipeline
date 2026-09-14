from __future__ import annotations

import pytest

from src.agents.context import WorkflowContext
from src.agents.triage import TriageAgent, _severity_for_score
from src.enrichment.clients import ThreatIntelClient
from src.enrichment.pipeline import EnrichmentPipeline


def test_severity_bands():
    assert _severity_for_score(95) == "critical"
    assert _severity_for_score(85) == "critical"
    assert _severity_for_score(84.9) == "high"
    assert _severity_for_score(70) == "high"
    assert _severity_for_score(40) == "medium"
    assert _severity_for_score(0) == "low"


@pytest.mark.asyncio
async def test_triage_agent_flags_injection_prompt_for_escalation(llm_record):
    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    enriched = await pipeline.enrich_batch([llm_record])

    context = WorkflowContext()
    context.enriched = enriched
    context = await TriageAgent(escalate_from="high").run(context)

    [finding] = context.findings
    assert finding.record_id == llm_record.record_id
    assert finding.severity in {"high", "critical"}
    assert finding.escalate is True
    assert any("prompt_injection_risk" in r for r in finding.reasons)


@pytest.mark.asyncio
async def test_triage_agent_does_not_escalate_benign_record(benign_llm_record):
    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    enriched = await pipeline.enrich_batch([benign_llm_record])

    context = WorkflowContext()
    context.enriched = enriched
    context = await TriageAgent(escalate_from="high").run(context)

    [finding] = context.findings
    assert finding.escalate is False


@pytest.mark.asyncio
async def test_triage_agent_respects_lower_escalation_threshold(benign_llm_record):
    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    enriched = await pipeline.enrich_batch([benign_llm_record])

    context = WorkflowContext()
    context.enriched = enriched
    context = await TriageAgent(escalate_from="low").run(context)

    [finding] = context.findings
    assert finding.escalate is True


def test_triage_agent_rejects_unknown_severity_band():
    with pytest.raises(ValueError, match="Unknown severity band"):
        TriageAgent(escalate_from="nope")
