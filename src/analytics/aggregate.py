"""Statistical aggregation over enriched telemetry records.

Turns a list of `EnrichedRecord` into a pandas DataFrame plus a compact
`RiskSummary`, which is what `charts.py` and the CLI report on.
"""

from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

from src.enrichment.pipeline import EnrichedRecord
from src.ingestion.schemas import LLMInteractionRecord, NetworkPayloadRecord

ANOMALY_RISK_THRESHOLD = 70.0


@dataclass
class RiskSummary:
    total_records: int
    mean_risk_score: float
    high_risk_count: int
    anomaly_count: int
    threat_score_distribution: dict[str, int]
    prompt_risk_distribution: dict[str, int]


def to_dataframe(enriched_records: list[EnrichedRecord]) -> pd.DataFrame:
    """Flatten enriched records into a tabular frame for analysis."""

    rows = []
    for item in enriched_records:
        record = item.record
        row: dict[str, object] = {
            "record_id": record.record_id,
            "timestamp": record.timestamp,
            "kind": record.kind.value,
            "risk_score": item.risk_score,
            "redacted_field_count": len(item.redacted_fields_found),
            "is_anomaly": item.risk_score >= ANOMALY_RISK_THRESHOLD,
        }
        if item.threat_intel is not None:
            row["abuse_score"] = item.threat_intel.abuse_score
            row["source_ip"] = item.threat_intel.ip_address
        if item.prompt_risk is not None:
            row["prompt_risk_score"] = item.prompt_risk.score
            row["prompt_risk_label"] = item.prompt_risk.label
        if isinstance(record, LLMInteractionRecord):
            row["user_id"] = record.user_id
            row["model"] = record.model
        elif isinstance(record, NetworkPayloadRecord):
            row["destination_port"] = record.destination_port
            row["protocol"] = record.protocol
        rows.append(row)

    return pd.DataFrame(rows)


def summarize_risk(enriched_records: list[EnrichedRecord]) -> RiskSummary:
    df = to_dataframe(enriched_records)

    if df.empty:
        return RiskSummary(
            total_records=0,
            mean_risk_score=0.0,
            high_risk_count=0,
            anomaly_count=0,
            threat_score_distribution={},
            prompt_risk_distribution={},
        )

    threat_bins = pd.cut(
        df.get("abuse_score", pd.Series(dtype=float)).dropna(),
        bins=[-1, 25, 50, 75, 100],
        labels=["low", "moderate", "elevated", "critical"],
    )
    threat_distribution = threat_bins.value_counts().to_dict() if not threat_bins.empty else {}

    prompt_distribution = (
        df["prompt_risk_label"].value_counts().to_dict() if "prompt_risk_label" in df.columns else {}
    )

    return RiskSummary(
        total_records=len(df),
        mean_risk_score=round(float(df["risk_score"].mean()), 2),
        high_risk_count=int((df["risk_score"] >= ANOMALY_RISK_THRESHOLD).sum()),
        anomaly_count=int(df["is_anomaly"].sum()),
        threat_score_distribution={str(k): int(v) for k, v in threat_distribution.items()},
        prompt_risk_distribution={str(k): int(v) for k, v in prompt_distribution.items()},
    )
