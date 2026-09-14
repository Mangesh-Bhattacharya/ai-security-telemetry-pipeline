from __future__ import annotations

import pytest

from src.pipeline import run_pipeline


@pytest.mark.asyncio
async def test_run_pipeline_end_to_end(tmp_path, monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    report_path = tmp_path / "dashboard.html"

    exit_code = await run_pipeline("data/samples/sample_logs.json", str(report_path))

    assert exit_code == 0
    assert report_path.exists()


@pytest.mark.asyncio
async def test_run_pipeline_missing_file_returns_error(tmp_path):
    exit_code = await run_pipeline(str(tmp_path / "missing.json"), str(tmp_path / "out.html"))
    assert exit_code == 1
