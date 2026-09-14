"""Incident response agent: drafts a structured write-up per escalated finding.

Deterministic and template-based on purpose — no LLM call in the hot path,
so this stays fully offline-testable like the rest of the pipeline. Swap in
a real model call (e.g. the Claude API) inside `_draft_body` to generate
richer remediation guidance without changing the agent's interface.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.agents.base import BaseAgent
from src.agents.context import WorkflowContext
from src.agents.triage import TriageFinding

_REMEDIATION_BY_KIND: dict[str, str] = {
    "llm_interaction": (
        "- Review the session transcript for policy violations.\n"
        "- If prompt injection is confirmed, add the pattern to the classifier's signal list.\n"
        "- Consider rate-limiting or flagging the originating user/session for review."
    ),
    "network_payload": (
        "- Confirm whether the source IP is expected (VPN, known partner) or should be blocklisted.\n"
        "- Check firewall/EDR logs for related activity from the same source in the last 24h.\n"
        "- Rotate any credentials that appeared in the payload, even if they were redacted here."
    ),
}


@dataclass
class IncidentDraft:
    record_id: str
    title: str
    body: str
    severity: str
    labels: list[str]

    @property
    def dedupe_label(self) -> str:
        return f"finding:{self.record_id}"


def _draft_title(finding: TriageFinding) -> str:
    return f"[{finding.severity.upper()}] Telemetry finding {finding.record_id} ({finding.kind})"


def _draft_body(finding: TriageFinding) -> str:
    reasons = "\n".join(f"- {reason}" for reason in finding.reasons) or "- (no specific signals recorded)"
    remediation = _REMEDIATION_BY_KIND.get(finding.kind, "- Review the record manually.")
    source_line = f"**Source IP:** {finding.source_ip}\n" if finding.source_ip else ""

    return (
        f"**Record ID:** `{finding.record_id}`\n"
        f"**Kind:** `{finding.kind}`\n"
        f"**Timestamp:** {finding.timestamp.isoformat()}\n"
        f"**Risk score:** {finding.risk_score}/100\n"
        f"**Severity:** {finding.severity}\n"
        f"{source_line}\n"
        f"### Signals\n{reasons}\n\n"
        f"### Recommended next steps\n{remediation}\n\n"
        f"_Filed automatically by the incident-response agent. All PII/secrets were "
        f"redacted before this record reached any enrichment API._"
    )


class IncidentResponseAgent(BaseAgent):
    """Turns each escalated triage finding into a ready-to-file incident draft."""

    name = "incident-response-agent"

    async def run(self, context: WorkflowContext) -> WorkflowContext:
        drafts: list[IncidentDraft] = []
        for finding in context.findings:
            if not finding.escalate:
                continue
            drafts.append(
                IncidentDraft(
                    record_id=finding.record_id,
                    title=_draft_title(finding),
                    body=_draft_body(finding),
                    severity=finding.severity,
                    labels=["security-finding", f"severity:{finding.severity}"],
                )
            )

        context.incident_drafts = drafts
        return context
