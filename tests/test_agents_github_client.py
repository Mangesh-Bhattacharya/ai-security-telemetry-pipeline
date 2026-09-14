from __future__ import annotations

import httpx
import pytest

from src.agents.github_client import GitHubIssueClient
from src.agents.incident_response import IncidentDraft


def _draft() -> IncidentDraft:
    return IncidentDraft(
        record_id="rec-1",
        title="[HIGH] Telemetry finding rec-1",
        body="details",
        severity="high",
        labels=["security-finding", "severity:high"],
    )


@pytest.mark.asyncio
async def test_file_finding_dry_runs_without_token_or_repo():
    client = GitHubIssueClient(token=None, repo=None)
    result = await client.file_finding(_draft())

    assert result.action == "dry_run"
    assert result.url is None


@pytest.mark.asyncio
async def test_file_finding_creates_issue_when_none_exists():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=[])
        return httpx.Response(201, json={"html_url": "https://github.com/o/r/issues/1"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        client = GitHubIssueClient(token="tok", repo="o/r", http_client=http_client)
        async with client:
            result = await client.file_finding(_draft())

    assert result.action == "created"
    assert result.url == "https://github.com/o/r/issues/1"


@pytest.mark.asyncio
async def test_file_finding_dedupes_against_existing_open_issue():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=[{"html_url": "https://github.com/o/r/issues/42"}])
        raise AssertionError("should not POST when an issue already exists")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        client = GitHubIssueClient(token="tok", repo="o/r", http_client=http_client)
        async with client:
            result = await client.file_finding(_draft())

    assert result.action == "existing"
    assert result.url == "https://github.com/o/r/issues/42"


@pytest.mark.asyncio
async def test_file_finding_falls_back_to_error_after_repeated_failures():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        client = GitHubIssueClient(token="tok", repo="o/r", http_client=http_client, max_retries=2)
        async with client:
            result = await client.file_finding(_draft())

    assert result.action.startswith("error:")
    assert result.url is None


@pytest.mark.asyncio
async def test_file_many_processes_all_drafts_sequentially():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=[])
        return httpx.Response(201, json={"html_url": "https://github.com/o/r/issues/1"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        client = GitHubIssueClient(token="tok", repo="o/r", http_client=http_client)
        async with client:
            results = await client.file_many([_draft(), _draft()])

    assert len(results) == 2
    assert all(r.action == "created" for r in results)


def test_is_configured_reflects_token_and_repo():
    assert GitHubIssueClient(token=None, repo=None).is_configured is False
    assert GitHubIssueClient(token="t", repo=None).is_configured is False
    assert GitHubIssueClient(token="t", repo="o/r").is_configured is True
