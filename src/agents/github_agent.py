"""Agent that files (or dry-runs) a GitHub Issue for every incident draft."""

from __future__ import annotations

from src.agents.base import BaseAgent
from src.agents.context import WorkflowContext
from src.agents.github_client import GitHubIssueClient


class GitHubIssueAgent(BaseAgent):
    """Connects the response layer to GitHub: one Issue per escalated finding."""

    name = "github-issue-agent"

    def __init__(self, client: GitHubIssueClient | None = None) -> None:
        self._client = client or GitHubIssueClient()

    async def run(self, context: WorkflowContext) -> WorkflowContext:
        async with self._client:
            context.issue_results = await self._client.file_many(context.incident_drafts)
        return context
