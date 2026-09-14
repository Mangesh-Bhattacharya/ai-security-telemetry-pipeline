"""End-to-end pipeline entry point: ingest -> redact -> enrich -> analyze.

Usage:
    python -m src.pipeline data/samples/sample_logs.json --report reports/dashboard.html
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from dotenv import load_dotenv

from src.analytics.aggregate import summarize_risk
from src.analytics.charts import generate_html_report
from src.enrichment.pipeline import EnrichmentPipeline
from src.ingestion.loader import IngestionError, load_records


async def run_pipeline(input_path: str, report_path: str) -> int:
    load_dotenv()

    try:
        ingestion_result = load_records(input_path)
    except IngestionError as exc:
        print(f"Ingestion failed: {exc}", file=sys.stderr)
        return 1

    print(f"Accepted {ingestion_result.accepted_count} records, rejected {ingestion_result.rejected_count}.")

    pipeline = EnrichmentPipeline()
    enriched = await pipeline.enrich_batch(ingestion_result.records)

    summary = summarize_risk(enriched)
    print(json.dumps(summary.__dict__, indent=2, default=str))

    output_path = generate_html_report(enriched, report_path)
    print(f"Dashboard written to {output_path}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="AI & Security Telemetry Enrichment Pipeline")
    parser.add_argument("input", help="Path to a JSON or CSV telemetry batch")
    parser.add_argument("--report", default=str(Path("reports") / "dashboard.html"), help="Output HTML report path")
    args = parser.parse_args()

    exit_code = asyncio.run(run_pipeline(args.input, args.report))
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
