"""Hosted API a client system's telemetry pipeline can POST batches to.

Runs the exact same `WorkflowOrchestrator` used by the CLI and the
GitHub Actions workflow — one agent workflow, three ways to trigger it.
A UI on top of this (the "app" for client systems) is a later phase; this
is the service layer it would call.
"""

from __future__ import annotations

import os
from dataclasses import asdict
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

from src.agents.context import WorkflowContext
from src.agents.orchestrator import WorkflowOrchestrator, default_agents

app = FastAPI(
    title="AI & Security Telemetry Agent Service",
    description=(
        "Hosted endpoint client systems submit telemetry batches to; runs the same "
        "agent workflow used by the CLI and the GitHub Actions job."
    ),
    version="0.1.0",
)


class TelemetryBatchRequest(BaseModel):
    records: list[dict[str, Any]] = Field(min_length=1, max_length=500)
    escalate_from: Literal["low", "medium", "high", "critical"] = "high"


class FindingResponse(BaseModel):
    record_id: str
    kind: str
    severity: str
    risk_score: float
    escalate: bool
    reasons: list[str]


class IssueResponse(BaseModel):
    record_id: str
    action: str
    title: str
    url: str | None


class StepLogResponse(BaseModel):
    agent_name: str
    status: str
    duration_seconds: float
    detail: str
    error: str | None


class TelemetryBatchResponse(BaseModel):
    accepted: int
    rejected: int
    summary: dict[str, Any]
    findings: list[FindingResponse]
    issues: list[IssueResponse]
    steps: list[StepLogResponse]


async def verify_api_key(authorization: str | None = Header(default=None)) -> None:
    """Bearer-token auth, opt-in via `SERVICE_API_KEY`.

    Unset means dev mode with auth disabled — a real deployment must set
    this (or put the service behind its own gateway) before pointing any
    client system at it.
    """

    expected = os.getenv("SERVICE_API_KEY")
    if not expected:
        return
    if authorization != f"Bearer {expected}":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing API key")


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post(
    "/telemetry/batch",
    response_model=TelemetryBatchResponse,
    dependencies=[Depends(verify_api_key)],
)
async def submit_batch(payload: TelemetryBatchRequest) -> TelemetryBatchResponse:
    context = WorkflowContext(
        initial_records=payload.records,
        report_path="reports/service_dashboard.html",
    )
    orchestrator = WorkflowOrchestrator(default_agents(escalate_from=payload.escalate_from))
    context = await orchestrator.run(context)

    if not context.succeeded:
        failed_step = next(s for s in context.step_log if s.status == "error")
        raise HTTPException(status_code=422, detail=f"{failed_step.agent_name} failed: {failed_step.error}")

    return TelemetryBatchResponse(
        accepted=len(context.raw_records),
        rejected=len(context.rejected),
        summary=asdict(context.summary) if context.summary else {},
        findings=[
            FindingResponse(
                record_id=f.record_id,
                kind=f.kind,
                severity=f.severity,
                risk_score=f.risk_score,
                escalate=f.escalate,
                reasons=f.reasons,
            )
            for f in context.findings
        ],
        issues=[
            IssueResponse(record_id=i.record_id, action=i.action, title=i.title, url=i.url)
            for i in context.issue_results
        ],
        steps=[
            StepLogResponse(
                agent_name=s.agent_name,
                status=s.status,
                duration_seconds=s.duration_seconds,
                detail=s.detail,
                error=s.error,
            )
            for s in context.step_log
        ],
    )
