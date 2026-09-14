from __future__ import annotations

import pytest
from pydantic import ValidationError

from src.ingestion.schemas import LLMInteractionRecord, NetworkPayloadRecord, TelemetryBatch


def test_llm_record_valid(llm_record):
    assert llm_record.record_id == "llm-test-1"
    assert llm_record.timestamp.tzinfo is not None


def test_llm_record_rejects_extra_fields():
    with pytest.raises(ValidationError):
        LLMInteractionRecord(
            record_id="x",
            timestamp="2026-09-01T12:00:00Z",
            session_id="s",
            user_id="u",
            model="m",
            prompt="p",
            unexpected_field="nope",
        )


def test_llm_record_requires_non_empty_ids():
    with pytest.raises(ValidationError):
        LLMInteractionRecord(
            record_id="",
            timestamp="2026-09-01T12:00:00Z",
            session_id="s",
            user_id="u",
            model="m",
            prompt="p",
        )


def test_network_record_validates_port_range():
    with pytest.raises(ValidationError):
        NetworkPayloadRecord(
            record_id="n",
            timestamp="2026-09-01T12:00:00Z",
            source_ip="1.2.3.4",
            destination_ip="5.6.7.8",
            destination_port=70000,
            protocol="TCP",
        )


def test_telemetry_batch_discriminates_by_kind(llm_record, network_record):
    batch = TelemetryBatch(records=[llm_record, network_record])
    assert len(batch.llm_records) == 1
    assert len(batch.network_records) == 1


def test_telemetry_batch_rejects_unknown_kind():
    with pytest.raises(ValidationError):
        TelemetryBatch(records=[{"kind": "carrier_pigeon"}])
