from __future__ import annotations

import pytest

from src.agents.context import WorkflowContext
from src.agents.pipeline_agents import AnalyticsAgent, EnrichmentAgent, IngestionAgent
from src.enrichment.clients import ThreatIntelClient
from src.enrichment.pipeline import EnrichmentPipeline


@pytest.mark.asyncio
async def test_ingestion_agent_loads_from_file():
    context = WorkflowContext(input_path="data/samples/sample_logs.json")
    context = await IngestionAgent().run(context)

    assert len(context.raw_records) == 5
    assert context.rejected == []


@pytest.mark.asyncio
async def test_ingestion_agent_loads_from_inline_records(llm_record):
    raw = llm_record.model_dump(mode="json")
    context = WorkflowContext(initial_records=[raw, {"kind": "bogus"}])
    context = await IngestionAgent().run(context)

    assert len(context.raw_records) == 1
    assert len(context.rejected) == 1


@pytest.mark.asyncio
async def test_ingestion_agent_requires_input_source():
    context = WorkflowContext()
    with pytest.raises(ValueError, match="input_path or initial_records"):
        await IngestionAgent().run(context)


@pytest.mark.asyncio
async def test_enrichment_agent_populates_enriched(llm_record, network_record):
    context = WorkflowContext()
    context.raw_records = [llm_record, network_record]

    agent = EnrichmentAgent(pipeline=EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None)))
    context = await agent.run(context)

    assert len(context.enriched) == 2


@pytest.mark.asyncio
async def test_analytics_agent_writes_report_and_summary(llm_record, tmp_path):
    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    enriched = await pipeline.enrich_batch([llm_record])

    context = WorkflowContext(report_path=str(tmp_path / "dashboard.html"))
    context.enriched = enriched

    context = await AnalyticsAgent().run(context)

    assert context.summary is not None
    assert context.generated_report_path.exists()
