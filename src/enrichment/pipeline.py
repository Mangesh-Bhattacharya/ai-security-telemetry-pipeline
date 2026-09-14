"""Orchestrates async enrichment across a validated telemetry batch.

Redaction always runs first (see `security.redaction`) so no raw secret or
PII value is ever handed to `ThreatIntelClient` or the prompt classifier.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from src.enrichment.clients import ThreatIntelClient, ThreatIntelResult
from src.enrichment.prompt_classifier import PromptInjectionClassifier, PromptRiskResult, SupportsClassify
from src.ingestion.schemas import LLMInteractionRecord, NetworkPayloadRecord, TelemetryRecord
from src.security.redaction import RedactionEngine


@dataclass
class EnrichedRecord:
    record: TelemetryRecord
    redacted_fields_found: list[str] = field(default_factory=list)
    threat_intel: ThreatIntelResult | None = None
    prompt_risk: PromptRiskResult | None = None

    @property
    def risk_score(self) -> float:
        """Aggregate 0-100 risk score blending threat intel and prompt risk."""

        components: list[float] = []
        if self.threat_intel is not None:
            components.append(self.threat_intel.abuse_score)
        if self.prompt_risk is not None:
            components.append(self.prompt_risk.score * 100)
        if self.redacted_fields_found:
            components.append(min(len(self.redacted_fields_found) * 10, 100))
        if not components:
            return 0.0
        return round(sum(components) / len(components), 2)


class EnrichmentPipeline:
    """Redacts, then enriches, every record in a telemetry batch."""

    def __init__(
        self,
        threat_client: ThreatIntelClient | None = None,
        prompt_classifier: SupportsClassify | None = None,
        redaction_engine: RedactionEngine | None = None,
    ) -> None:
        self._threat_client = threat_client or ThreatIntelClient()
        self._prompt_classifier = prompt_classifier or PromptInjectionClassifier()
        self._redactor = redaction_engine or RedactionEngine()

    async def enrich_record(self, record: TelemetryRecord) -> EnrichedRecord:
        enriched = EnrichedRecord(record=record)

        if isinstance(record, LLMInteractionRecord):
            prompt_result = self._redactor.redact_text(record.prompt)
            response_result = self._redactor.redact_text(record.response)
            enriched.redacted_fields_found = prompt_result.found + response_result.found
            enriched.prompt_risk = self._prompt_classifier.classify(prompt_result.text)
            if record.source_ip:
                enriched.threat_intel = await self._threat_client.lookup_ip(record.source_ip)

        elif isinstance(record, NetworkPayloadRecord):
            payload_result = self._redactor.redact_text(record.payload_snippet)
            enriched.redacted_fields_found = payload_result.found
            enriched.threat_intel = await self._threat_client.lookup_ip(record.source_ip)

        return enriched

    async def enrich_batch(self, records: list[TelemetryRecord]) -> list[EnrichedRecord]:
        results: list[EnrichedRecord] = []
        async with self._threat_client:
            for record in records:
                results.append(await self.enrich_record(record))
        return results
