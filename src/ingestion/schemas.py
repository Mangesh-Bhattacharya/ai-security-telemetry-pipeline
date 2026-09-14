"""Pydantic v2 schemas for raw telemetry records.

Two record shapes are supported: LLM interaction traces (prompt/response
pairs from an application using an LLM) and network payload logs (raw
connection metadata). Both validate on ingestion so malformed records are
rejected before they reach redaction or enrichment.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class RecordKind(StrEnum):
    LLM_INTERACTION = "llm_interaction"
    NETWORK_PAYLOAD = "network_payload"


class LLMInteractionRecord(BaseModel):
    """A single prompt/response exchange captured from an LLM application."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal[RecordKind.LLM_INTERACTION] = RecordKind.LLM_INTERACTION
    record_id: str = Field(min_length=1)
    timestamp: datetime
    session_id: str = Field(min_length=1)
    user_id: str = Field(min_length=1)
    model: str = Field(min_length=1)
    prompt: str
    response: str = ""
    source_ip: str | None = None
    metadata: dict[str, str] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def _ensure_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value


class NetworkPayloadRecord(BaseModel):
    """A raw network connection/payload log line."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal[RecordKind.NETWORK_PAYLOAD] = RecordKind.NETWORK_PAYLOAD
    record_id: str = Field(min_length=1)
    timestamp: datetime
    source_ip: str = Field(min_length=1)
    destination_ip: str = Field(min_length=1)
    destination_port: int = Field(ge=0, le=65535)
    protocol: str = Field(min_length=1)
    payload_snippet: str = ""
    bytes_transferred: int = Field(ge=0, default=0)

    @field_validator("timestamp")
    @classmethod
    def _ensure_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value


TelemetryRecord = Annotated[
    LLMInteractionRecord | NetworkPayloadRecord,
    Field(discriminator="kind"),
]


class TelemetryBatch(BaseModel):
    """A validated batch of telemetry records ready for downstream processing."""

    model_config = ConfigDict(extra="forbid")

    records: list[TelemetryRecord]

    @property
    def llm_records(self) -> list[LLMInteractionRecord]:
        return [r for r in self.records if isinstance(r, LLMInteractionRecord)]

    @property
    def network_records(self) -> list[NetworkPayloadRecord]:
        return [r for r in self.records if isinstance(r, NetworkPayloadRecord)]
