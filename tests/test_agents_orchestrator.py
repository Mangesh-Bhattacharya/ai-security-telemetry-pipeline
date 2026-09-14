from __future__ import annotations

import pytest

from src.agents.base import BaseAgent
from src.agents.context import WorkflowContext
from src.agents.orchestrator import WorkflowOrchestrator, run_workflow


@pytest.mark.asyncio
async def test_run_workflow_end_to_end_dry_runs_github(tmp_path, monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_REPO", raising=False)

    report_path = tmp_path / "dashboard.html"
    context = await run_workflow("data/samples/sample_logs.json", str(report_path), escalate_from="high")

    assert context.succeeded
    assert len(context.raw_records) == 5
    assert len(context.enriched) == 5
    assert context.summary is not None
    assert report_path.exists()
    assert len(context.findings) == 5

    # The injection sample (llm-0002) and the flagged-IP + leaked-key sample
    # (net-0001) are both critical and should escalate to a dry-run GitHub
    # issue each; the rest stay below the "high" escalation threshold.
    escalated_ids = {f.record_id for f in context.findings if f.escalate}
    assert escalated_ids == {"llm-0002", "net-0001"}
    assert len(context.incident_drafts) == 2
    assert all(issue.action == "dry_run" for issue in context.issue_results)
    assert [step.agent_name for step in context.step_log] == [
        "ingestion-agent",
        "enrichment-agent",
        "analytics-agent",
        "triage-agent",
        "incident-response-agent",
        "github-issue-agent",
    ]


@pytest.mark.asyncio
async def test_orchestrator_stops_chain_on_agent_failure():
    class BoomAgent(BaseAgent):
        name = "boom-agent"

        async def run(self, context: WorkflowContext) -> WorkflowContext:
            raise RuntimeError("boom")

    class NeverRunsAgent(BaseAgent):
        name = "never-runs-agent"
        ran = False

        async def run(self, context: WorkflowContext) -> WorkflowContext:
            NeverRunsAgent.ran = True
            return context

    orchestrator = WorkflowOrchestrator([BoomAgent(), NeverRunsAgent()])
    context = await orchestrator.run(WorkflowContext())

    assert context.succeeded is False
    assert NeverRunsAgent.ran is False
    assert context.step_log[0].agent_name == "boom-agent"
    assert context.step_log[0].status == "error"
    assert "boom" in context.step_log[0].error
