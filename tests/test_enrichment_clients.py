from __future__ import annotations

import httpx
import pytest

from src.enrichment.clients import ThreatIntelClient


@pytest.mark.asyncio
async def test_lookup_ip_uses_mock_when_no_api_key():
    client = ThreatIntelClient(api_key=None)
    result = await client.lookup_ip("8.8.8.8")
    assert result.is_mock is True
    assert 0 <= result.abuse_score <= 100


@pytest.mark.asyncio
async def test_mock_lookup_is_deterministic():
    client = ThreatIntelClient(api_key=None)
    first = await client.lookup_ip("1.2.3.4")
    second = await client.lookup_ip("1.2.3.4")
    assert first.abuse_score == second.abuse_score


@pytest.mark.asyncio
async def test_lookup_ip_success_with_mocked_transport():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 87, "countryCode": "US"}})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        client = ThreatIntelClient(api_key="fake-key", http_client=http_client)
        async with client:
            result = await client.lookup_ip("9.9.9.9")

    assert result.is_mock is False
    assert result.abuse_score == 87
    assert result.country_code == "US"


@pytest.mark.asyncio
async def test_lookup_ip_falls_back_to_mock_after_repeated_failures():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        client = ThreatIntelClient(api_key="fake-key", http_client=http_client, max_retries=2)
        async with client:
            result = await client.lookup_ip("9.9.9.9")

    assert result.is_mock is True
    assert result.source.startswith("mock_fallback_after_error")


@pytest.mark.asyncio
async def test_lookup_many_runs_concurrently():
    client = ThreatIntelClient(api_key=None)
    results = await client.lookup_many(["1.1.1.1", "2.2.2.2", "3.3.3.3"])
    assert len(results) == 3
    assert {r.ip_address for r in results} == {"1.1.1.1", "2.2.2.2", "3.3.3.3"}
