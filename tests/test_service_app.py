from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from src.service.app import app

client = TestClient(app)

_SAMPLE_RECORDS = json.loads(Path("data/samples/sample_logs.json").read_text(encoding="utf-8"))["records"]


def test_healthz_returns_ok():
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_submit_batch_returns_findings_and_dry_run_issues(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_REPO", raising=False)
    monkeypatch.delenv("SERVICE_API_KEY", raising=False)

    response = client.post("/telemetry/batch", json={"records": _SAMPLE_RECORDS, "escalate_from": "high"})

    assert response.status_code == 200
    body = response.json()
    assert body["accepted"] == 5
    assert body["rejected"] == 0
    assert len(body["steps"]) == 6
    escalated = {f["record_id"] for f in body["findings"] if f["escalate"]}
    assert escalated == {"llm-0002", "net-0001"}
    assert len(body["issues"]) == 2
    assert all(issue["action"] == "dry_run" for issue in body["issues"])


def test_submit_batch_reports_rejected_rows_without_failing(monkeypatch):
    monkeypatch.delenv("SERVICE_API_KEY", raising=False)

    payload = {"records": [{"kind": "not_a_real_kind"}]}
    response = client.post("/telemetry/batch", json=payload)

    assert response.status_code == 200
    body = response.json()
    assert body["accepted"] == 0
    assert body["rejected"] == 1


def test_submit_batch_rejects_empty_record_list(monkeypatch):
    monkeypatch.delenv("SERVICE_API_KEY", raising=False)

    response = client.post("/telemetry/batch", json={"records": []})

    assert response.status_code == 422


def test_submit_batch_requires_api_key_when_configured(monkeypatch):
    monkeypatch.setenv("SERVICE_API_KEY", "topsecret")

    unauthorized = client.post("/telemetry/batch", json={"records": _SAMPLE_RECORDS})
    assert unauthorized.status_code == 401

    authorized = client.post(
        "/telemetry/batch",
        json={"records": _SAMPLE_RECORDS},
        headers={"Authorization": "Bearer topsecret"},
    )
    assert authorized.status_code == 200


def test_healthz_bypasses_api_key_auth(monkeypatch):
    monkeypatch.setenv("SERVICE_API_KEY", "topsecret")
    response = client.get("/healthz")
    assert response.status_code == 200
