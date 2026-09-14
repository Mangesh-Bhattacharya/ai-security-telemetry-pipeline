from __future__ import annotations

import pytest

from src.agents.context import WorkflowContext
from src.agents.github_agent import GitHubIssueAgent
from src.agents.github_client import GitHubIssueClient
from src.agents.incident_response import IncidentDraft


@pytest.mark.asyncio
async def test_github_issue_agent_dry_runs_without_configured_client():
    context = WorkflowContext()
    context.incident_drafts = [
        IncidentDraft(
            record_id="rec-1",
            title="t",
            body="b",
            severity="high",
            labels=["security-finding"],
        )
    ]

    context = await GitHubIssueAgent(client=GitHubIssueClient(token=None, repo=None)).run(context)

    assert len(context.issue_results) == 1
    assert context.issue_results[0].action == "dry_run"


@pytest.mark.asyncio
async def test_github_issue_agent_handles_no_drafts():
    context = WorkflowContext()
    context.incident_drafts = []

    context = await GitHubIssueAgent(client=GitHubIssueClient(token=None, repo=None)).run(context)

    assert context.issue_results == []
