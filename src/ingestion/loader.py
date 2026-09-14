"""Batch ingestion of JSON/CSV security logs and LLM prompt traces.

Records are validated one at a time so a single malformed row does not
sink an entire batch; rejects are collected for observability instead of
raising immediately.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from src.ingestion.schemas import (
    LLMInteractionRecord,
    NetworkPayloadRecord,
    RecordKind,
    TelemetryRecord,
)

_KIND_TO_MODEL: dict[str, type] = {
    RecordKind.LLM_INTERACTION.value: LLMInteractionRecord,
    RecordKind.NETWORK_PAYLOAD.value: NetworkPayloadRecord,
}


class IngestionError(Exception):
    """Raised when a batch cannot be read at all (bad file/format)."""


@dataclass
class IngestionResult:
    """Outcome of loading a batch: validated records plus per-row rejects."""

    records: list[TelemetryRecord] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)

    @property
    def accepted_count(self) -> int:
        return len(self.records)

    @property
    def rejected_count(self) -> int:
        return len(self.rejected)


def _coerce_record(raw: dict[str, Any]) -> TelemetryRecord:
    kind = raw.get("kind")
    model = _KIND_TO_MODEL.get(kind)
    if model is None:
        raise ValueError(
            f"Unknown or missing 'kind' field: {kind!r}. "
            f"Expected one of {list(_KIND_TO_MODEL)}."
        )
    return model.model_validate(raw)


def _read_json(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    if isinstance(payload, dict):
        payload = payload.get("records", [payload])
    if not isinstance(payload, list):
        raise IngestionError(f"Expected a JSON array or {{'records': [...]}} in {path}")
    return payload


def _read_csv(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        return [dict(row) for row in reader]


def load_records(path: str | Path) -> IngestionResult:
    """Load and validate a batch of telemetry records from a JSON or CSV file."""

    file_path = Path(path)
    if not file_path.exists():
        raise IngestionError(f"No such file: {file_path}")

    suffix = file_path.suffix.lower()
    if suffix == ".json":
        raw_rows = _read_json(file_path)
    elif suffix == ".csv":
        raw_rows = _read_csv(file_path)
    else:
        raise IngestionError(f"Unsupported file extension: {suffix}")

    result = IngestionResult()
    for index, raw in enumerate(raw_rows):
        try:
            result.records.append(_coerce_record(raw))
        except (ValidationError, ValueError) as exc:
            result.rejected.append({"index": index, "raw": raw, "error": str(exc)})
    return result
