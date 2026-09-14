from __future__ import annotations

import json

import pytest

from src.ingestion.loader import IngestionError, load_records


def test_load_records_from_json(tmp_path):
    payload = {
        "records": [
            {
                "kind": "llm_interaction",
                "record_id": "a1",
                "timestamp": "2026-09-01T12:00:00Z",
                "session_id": "s1",
                "user_id": "u1",
                "model": "claude-sonnet-5",
                "prompt": "hello",
            }
        ]
    }
    path = tmp_path / "batch.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    result = load_records(path)

    assert result.accepted_count == 1
    assert result.rejected_count == 0


def test_load_records_rejects_malformed_rows_without_failing_batch(tmp_path):
    payload = {
        "records": [
            {"kind": "llm_interaction", "record_id": "ok", "timestamp": "2026-09-01T12:00:00Z",
             "session_id": "s", "user_id": "u", "model": "m", "prompt": "p"},
            {"kind": "llm_interaction", "record_id": "", "timestamp": "2026-09-01T12:00:00Z",
             "session_id": "s", "user_id": "u", "model": "m", "prompt": "p"},
            {"kind": "unknown_kind"},
        ]
    }
    path = tmp_path / "batch.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    result = load_records(path)

    assert result.accepted_count == 1
    assert result.rejected_count == 2


def test_load_records_missing_file_raises():
    with pytest.raises(IngestionError):
        load_records("does_not_exist.json")


def test_load_records_unsupported_extension_raises(tmp_path):
    path = tmp_path / "batch.txt"
    path.write_text("nope", encoding="utf-8")
    with pytest.raises(IngestionError):
        load_records(path)


def test_load_records_from_csv(tmp_path):
    path = tmp_path / "batch.csv"
    path.write_text(
        "kind,record_id,timestamp,source_ip,destination_ip,destination_port,protocol,payload_snippet,bytes_transferred\n"
        "network_payload,n1,2026-09-01T12:00:00Z,1.2.3.4,5.6.7.8,443,TCP,hello,100\n",
        encoding="utf-8",
    )

    result = load_records(path)

    assert result.accepted_count == 1
