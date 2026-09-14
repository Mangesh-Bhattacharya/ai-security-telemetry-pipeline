"""Async GitHub Issues client with dedupe and a dry-run fallback.

Mirrors `src.enrichment.clients.ThreatIntelClient`: no token/repo configured
means every call dry-runs instead of hitting the network, so the agent
workflow (and its tests) never require live GitHub credentials by default.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass

import httpx

from src.agents.incident_response import IncidentDraft

DEFAULT_TIMEOUT = 10.0
MAX_RETRIES = 3
BASE_BACKOFF_SECONDS = 0.5


@dataclass
class IssueResult:
    record_id: str
    action: str  # created | existing | dry_run | error
    title: str
    url: str | None = None


class GitHubIssueClient:
    """Files (or dry-runs) a GitHub Issue per incident draft, deduping by label."""

    def __init__(
        self,
        token: str | None = None,
        repo: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        max_retries: int = MAX_RETRIES,
    ) -> None:
        self._token = token if token is not None else os.getenv("GITHUB_TOKEN")
        self._repo = repo if repo is not None else os.getenv("GITHUB_REPO")
        self._client = http_client
        self._owns_client = http_client is None
        self._max_retries = max_retries

    @property
    def is_configured(self) -> bool:
        return bool(self._token and self._repo)

    async def __aenter__(self) -> GitHubIssueClient:
        # Same rationale as ThreatIntelClient: skip the real HTTP client
        # entirely in dry-run mode, since file_finding never touches it.
        if self._client is None and self.is_configured:
            self._client = httpx.AsyncClient(timeout=DEFAULT_TIMEOUT)
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    async def _find_existing_issue(self, dedupe_label: str) -> str | None:
        assert self._client is not None
        url = f"https://api.github.com/repos/{self._repo}/issues"
        response = await self._client.get(
            url, headers=self._headers(), params={"labels": dedupe_label, "state": "all"}
        )
        response.raise_for_status()
        issues = response.json()
        return issues[0]["html_url"] if issues else None

    async def _create_issue(self, draft: IncidentDraft) -> dict:
        assert self._client is not None
        url = f"https://api.github.com/repos/{self._repo}/issues"
        payload = {
            "title": draft.title,
            "body": draft.body,
            "labels": [*draft.labels, draft.dedupe_label],
        }
        response = await self._client.post(url, headers=self._headers(), json=payload)
        response.raise_for_status()
        return response.json()

    async def file_finding(self, draft: IncidentDraft) -> IssueResult:
        if not self.is_configured:
            return IssueResult(record_id=draft.record_id, action="dry_run", title=draft.title)

        if self._client is None:
            raise RuntimeError("GitHubIssueClient must be used as an async context manager")

        last_exc: Exception | None = None
        for attempt in range(self._max_retries):
            try:
                existing_url = await self._find_existing_issue(draft.dedupe_label)
                if existing_url:
                    return IssueResult(
                        record_id=draft.record_id, action="existing", title=draft.title, url=existing_url
                    )

                created = await self._create_issue(draft)
                return IssueResult(
                    record_id=draft.record_id,
                    action="created",
                    title=draft.title,
                    url=created.get("html_url"),
                )
            except (httpx.HTTPError, KeyError, ValueError) as exc:
                last_exc = exc
                if attempt < self._max_retries - 1:
                    await asyncio.sleep(BASE_BACKOFF_SECONDS * (2**attempt))

        return IssueResult(
            record_id=draft.record_id,
            action=f"error:{type(last_exc).__name__}",
            title=draft.title,
        )

    async def file_many(self, drafts: list[IncidentDraft]) -> list[IssueResult]:
        results = []
        for draft in drafts:  # sequential: avoid racing dedupe lookups against our own creates
            results.append(await self.file_finding(draft))
        return results
