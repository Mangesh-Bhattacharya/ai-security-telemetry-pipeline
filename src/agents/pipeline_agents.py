"""Agents wrapping the ingest -> redact/enrich -> analyze pipeline stages.

These don't reimplement any logic — they adapt the existing `src.ingestion`,
`src.enrichment`, and `src.analytics` modules to the agent contract so they
can be composed into a `WorkflowOrchestrator` run alongside the response
agents in `src.agents.response`.
"""

from __future__ import annotations

from src.agents.base import BaseAgent
from src.agents.context import WorkflowContext
from src.analytics.aggregate import summarize_risk
from src.analytics.charts import generate_html_report
from src.enrichment.pipeline import EnrichmentPipeline
from src.ingestion.loader import coerce_record
from src.ingestion.schemas import TelemetryRecord


class IngestionAgent(BaseAgent):
    """Loads and validates a telemetry batch, from a file or inline records."""

    name = "ingestion-agent"

    async def run(self, context: WorkflowContext) -> WorkflowContext:
        if context.initial_records is not None:
            records: list[TelemetryRecord] = []
            rejected: list[dict] = []
            for index, raw in enumerate(context.initial_records):
                try:
                    records.append(coerce_record(raw))
                except Exception as exc:  # noqa: BLE001 - malformed input is expected, not exceptional
                    rejected.append({"index": index, "raw": raw, "error": str(exc)})
            context.raw_records = records
            context.rejected = rejected
        elif context.input_path is not None:
            from src.ingestion.loader import load_records

            result = load_records(context.input_path)
            context.raw_records = result.records
            context.rejected = result.rejected
        else:
            raise ValueError("WorkflowContext needs either input_path or initial_records")

        return context


class EnrichmentAgent(BaseAgent):
    """Redacts and enriches every accepted record with threat/AI risk signals."""

    name = "enrichment-agent"

    def __init__(self, pipeline: EnrichmentPipeline | None = None) -> None:
        self._pipeline = pipeline or EnrichmentPipeline()

    async def run(self, context: WorkflowContext) -> WorkflowContext:
        context.enriched = await self._pipeline.enrich_batch(context.raw_records)
        return context


class AnalyticsAgent(BaseAgent):
    """Aggregates risk and renders the standalone dashboard."""

    name = "analytics-agent"

    async def run(self, context: WorkflowContext) -> WorkflowContext:
        context.summary = summarize_risk(context.enriched)
        context.generated_report_path = generate_html_report(context.enriched, context.report_path)
        return context
