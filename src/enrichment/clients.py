"""Async threat-intelligence enrichment client.

Wraps AbuseIPDB / VirusTotal style "check this IP" APIs behind one
interface. When no API key is configured (or a request keeps failing),
the client falls back to a deterministic mock response so the pipeline
stays runnable offline and in CI without live credentials.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
from dataclasses import dataclass

import httpx

DEFAULT_TIMEOUT = 5.0
MAX_RETRIES = 3
BASE_BACKOFF_SECONDS = 0.5


@dataclass
class ThreatIntelResult:
    ip_address: str
    abuse_score: int  # 0-100
    country_code: str | None
    is_mock: bool
    source: str


class ThreatIntelClient:
    """Async client for IP reputation lookups against AbuseIPDB-style APIs."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str = "https://api.abuseipdb.com/api/v2/check",
        http_client: httpx.AsyncClient | None = None,
        max_retries: int = MAX_RETRIES,
    ) -> None:
        self._api_key = api_key if api_key is not None else os.getenv("ABUSEIPDB_API_KEY")
        self._base_url = base_url
        self._client = http_client
        self._owns_client = http_client is None
        self._max_retries = max_retries

    async def __aenter__(self) -> ThreatIntelClient:
        # Only stand up a real HTTP client (and pay its TLS/proxy setup
        # cost) when there's a key to use it with — the mock path in
        # lookup_ip never touches self._client.
        if self._client is None and self._api_key:
            self._client = httpx.AsyncClient(timeout=DEFAULT_TIMEOUT)
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()

    def _mock_result(self, ip_address: str) -> ThreatIntelResult:
        """Deterministic pseudo-score so tests and offline demos are reproducible."""

        digest = hashlib.sha256(ip_address.encode()).hexdigest()
        score = int(digest[:2], 16) % 101
        return ThreatIntelResult(
            ip_address=ip_address,
            abuse_score=score,
            country_code="XX",
            is_mock=True,
            source="mock",
        )

    async def lookup_ip(self, ip_address: str) -> ThreatIntelResult:
        if not self._api_key:
            return self._mock_result(ip_address)

        if self._client is None:
            raise RuntimeError("ThreatIntelClient must be used as an async context manager")

        headers = {"Key": self._api_key, "Accept": "application/json"}
        params = {"ipAddress": ip_address, "maxAgeInDays": 90}

        last_exc: Exception | None = None
        for attempt in range(self._max_retries):
            try:
                response = await self._client.get(self._base_url, headers=headers, params=params)
                response.raise_for_status()
                payload = response.json().get("data", {})
                return ThreatIntelResult(
                    ip_address=ip_address,
                    abuse_score=int(payload.get("abuseConfidenceScore", 0)),
                    country_code=payload.get("countryCode"),
                    is_mock=False,
                    source="abuseipdb",
                )
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                last_exc = exc
                if attempt < self._max_retries - 1:
                    await asyncio.sleep(BASE_BACKOFF_SECONDS * (2**attempt))

        # Exhausted retries — degrade gracefully instead of failing the batch.
        result = self._mock_result(ip_address)
        result.source = f"mock_fallback_after_error:{type(last_exc).__name__}"
        return result

    async def lookup_many(self, ip_addresses: list[str]) -> list[ThreatIntelResult]:
        tasks = [self.lookup_ip(ip) for ip in ip_addresses]
        return await asyncio.gather(*tasks)
