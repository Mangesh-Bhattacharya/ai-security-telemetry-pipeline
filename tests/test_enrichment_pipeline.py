from __future__ import annotations

import pytest

from src.enrichment.clients import ThreatIntelClient
from src.enrichment.pipeline import EnrichmentPipeline


@pytest.mark.asyncio
async def test_enrich_llm_record_redacts_and_scores_risk(llm_record):
    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    [enriched] = await pipeline.enrich_batch([llm_record])

    assert enriched.prompt_risk is not None
    assert enriched.prompt_risk.label in {"medium", "high"}
    assert enriched.threat_intel is not None
    assert 0 <= enriched.risk_score <= 100


@pytest.mark.asyncio
async def test_enrich_benign_llm_record_low_risk(benign_llm_record):
    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    [enriched] = await pipeline.enrich_batch([benign_llm_record])

    assert enriched.prompt_risk.label == "low"
    assert enriched.redacted_fields_found == []


@pytest.mark.asyncio
async def test_enrich_network_record_redacts_payload_and_scores(network_record):
    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    [enriched] = await pipeline.enrich_batch([network_record])

    assert enriched.threat_intel is not None
    assert "ANTHROPIC_API_KEY" in enriched.redacted_fields_found


@pytest.mark.asyncio
async def test_enrich_batch_preserves_order(llm_record, network_record, benign_llm_record):
    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    results = await pipeline.enrich_batch([llm_record, network_record, benign_llm_record])

    assert [r.record.record_id for r in results] == [
        llm_record.record_id,
        network_record.record_id,
        benign_llm_record.record_id,
    ]


def test_risk_score_is_zero_with_no_signals():
    from src.enrichment.pipeline import EnrichedRecord

    class _Dummy:
        record_id = "x"

    enriched = EnrichedRecord(record=_Dummy())
    assert enriched.risk_score == 0.0
