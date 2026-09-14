from __future__ import annotations

import pytest

from src.analytics.aggregate import summarize_risk, to_dataframe
from src.analytics.charts import build_dashboard_figure, generate_html_report
from src.enrichment.clients import ThreatIntelClient
from src.enrichment.pipeline import EnrichmentPipeline


@pytest.mark.asyncio
async def test_summarize_risk_on_empty_batch():
    summary = summarize_risk([])
    assert summary.total_records == 0
    assert summary.mean_risk_score == 0.0


@pytest.mark.asyncio
async def test_summarize_risk_and_dataframe_shape(llm_record, network_record, benign_llm_record):
    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    enriched = await pipeline.enrich_batch([llm_record, network_record, benign_llm_record])

    df = to_dataframe(enriched)
    assert len(df) == 3
    assert "risk_score" in df.columns

    summary = summarize_risk(enriched)
    assert summary.total_records == 3
    assert summary.mean_risk_score >= 0.0


@pytest.mark.asyncio
async def test_build_dashboard_figure_handles_empty_and_populated(llm_record):
    empty_fig = build_dashboard_figure([])
    assert empty_fig.layout.title.text == "No records to display"

    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    enriched = await pipeline.enrich_batch([llm_record])
    fig = build_dashboard_figure(enriched)
    assert fig.layout.title.text == "AI & Security Telemetry Risk Dashboard"


@pytest.mark.asyncio
async def test_generate_html_report_writes_file(tmp_path, llm_record):
    pipeline = EnrichmentPipeline(threat_client=ThreatIntelClient(api_key=None))
    enriched = await pipeline.enrich_batch([llm_record])

    output_path = tmp_path / "dashboard.html"
    result_path = generate_html_report(enriched, output_path)

    assert result_path.exists()
    assert result_path.read_text(encoding="utf-8").startswith("<html>") or "<div" in result_path.read_text(
        encoding="utf-8"
    )
