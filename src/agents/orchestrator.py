"""Supervisor that runs the full agent workflow end to end.

Pipeline agents (ingest -> enrich -> analyze) feed response agents
(triage -> incident response -> GitHub issue filing). Each step's outcome
is logged to `WorkflowContext.step_log` for observability, and a hard
failure in one agent stops the chain rather than running the rest against
incomplete state.

Usage:
    python -m src.agents data/samples/sample_logs.json --report reports/agent_dashboard.html
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import UTC, datetime

from dotenv import load_dotenv

from src.agents.base import BaseAgent
from src.agents.context import AgentStepLog, WorkflowContext
from src.agents.github_agent import GitHubIssueAgent
from src.agents.incident_response import IncidentResponseAgent
from src.agents.pipeline_agents import AnalyticsAgent, EnrichmentAgent, IngestionAgent
from src.agents.triage import TriageAgent


def default_agents(escalate_from: str = "high") -> list[BaseAgent]:
    return [
        IngestionAgent(),
        EnrichmentAgent(),
        AnalyticsAgent(),
        TriageAgent(escalate_from=escalate_from),
        IncidentResponseAgent(),
        GitHubIssueAgent(),
    ]


class WorkflowOrchestrator:
    """Runs a fixed chain of agents against a shared `WorkflowContext`."""

    def __init__(self, agents: list[BaseAgent] | None = None) -> None:
        self._agents = agents if agents is not None else default_agents()

    async def run(self, context: WorkflowContext) -> WorkflowContext:
        for agent in self._agents:
            started_at = datetime.now(UTC)
            try:
                context = await agent.run(context)
            except Exception as exc:  # noqa: BLE001 - captured into the step log, not swallowed
                context.step_log.append(
                    _step_log(agent.name, started_at, status="error", detail="", error=str(exc))
                )
                break
            else:
                context.step_log.append(
                    _step_log(agent.name, started_at, status="ok", detail=_summarize(agent.name, context))
                )
        return context


def _step_log(
    agent_name: str, started_at: datetime, *, status: str, detail: str, error: str | None = None
) -> AgentStepLog:
    return AgentStepLog(
        agent_name=agent_name,
        started_at=started_at,
        finished_at=datetime.now(UTC),
        status=status,
        detail=detail,
        error=error,
    )


def _summarize(agent_name: str, context: WorkflowContext) -> str:
    if agent_name == IngestionAgent.name:
        return f"accepted={len(context.raw_records)} rejected={len(context.rejected)}"
    if agent_name == EnrichmentAgent.name:
        return f"enriched={len(context.enriched)}"
    if agent_name == AnalyticsAgent.name:
        return f"report={context.generated_report_path}"
    if agent_name == TriageAgent.name:
        escalated = sum(1 for f in context.findings if f.escalate)
        return f"findings={len(context.findings)} escalated={escalated}"
    if agent_name == IncidentResponseAgent.name:
        return f"drafts={len(context.incident_drafts)}"
    if agent_name == GitHubIssueAgent.name:
        return f"issues={len(context.issue_results)}"
    return ""


async def run_workflow(input_path: str, report_path: str, escalate_from: str = "high") -> WorkflowContext:
    load_dotenv()
    context = WorkflowContext(input_path=input_path, report_path=report_path)
    orchestrator = WorkflowOrchestrator(default_agents(escalate_from=escalate_from))
    return await orchestrator.run(context)


def _print_report(context: WorkflowContext) -> None:
    for step in context.step_log:
        marker = "OK " if step.status == "ok" else "ERR"
        print(f"[{marker}] {step.agent_name} ({step.duration_seconds:.2f}s) {step.detail or step.error}")

    if context.summary is not None:
        print(f"\nMean risk score: {context.summary.mean_risk_score}")
        print(f"High-risk records: {context.summary.high_risk_count}")

    for issue in context.issue_results:
        print(f"Issue[{issue.action}] {issue.title} -> {issue.url or '(dry run)'}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the AI & security telemetry agent workflow")
    parser.add_argument("input", help="Path to a JSON or CSV telemetry batch")
    parser.add_argument("--report", default="reports/agent_dashboard.html", help="Output HTML report path")
    parser.add_argument(
        "--escalate-from",
        default="high",
        choices=["low", "medium", "high", "critical"],
        help="Minimum severity that triggers incident response / GitHub filing",
    )
    args = parser.parse_args()

    context = asyncio.run(run_workflow(args.input, args.report, args.escalate_from))
    _print_report(context)
    sys.exit(0 if context.succeeded else 1)


if __name__ == "__main__":
    main()
