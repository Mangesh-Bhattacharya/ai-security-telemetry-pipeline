"""PII redaction and secret masking engine.

Runs before any record is dispatched to an external enrichment API
(zero-trust: nothing sensitive leaves the process boundary). Prefers
Microsoft Presidio for PII detection when installed, and always applies
the regex secret patterns from `patterns.py` since Presidio doesn't cover
API keys or cloud credentials out of the box.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from src.security.patterns import PATTERNS, RedactionPattern

try:  # pragma: no cover - exercised only when presidio is installed
    from presidio_analyzer import AnalyzerEngine

    _PRESIDIO_AVAILABLE = True
except ImportError:  # pragma: no cover
    _PRESIDIO_AVAILABLE = False

_PRESIDIO_TO_LABEL = {
    "PERSON": "PERSON_NAME",
    "PHONE_NUMBER": "PHONE",
    "EMAIL_ADDRESS": "EMAIL",
    "LOCATION": "LOCATION",
    "CREDIT_CARD": "CREDIT_CARD",
    "US_SSN": "SSN",
    "IP_ADDRESS": "IPV4",
}


@dataclass
class RedactionResult:
    text: str
    found: list[str] = field(default_factory=list)

    @property
    def was_redacted(self) -> bool:
        return bool(self.found)


class RedactionEngine:
    """Scans and masks PII/secrets in free text before it leaves the trust boundary."""

    def __init__(self, patterns: list[RedactionPattern] | None = None, use_presidio: bool = True) -> None:
        self._patterns = patterns if patterns is not None else PATTERNS
        self._analyzer = None
        if use_presidio and _PRESIDIO_AVAILABLE:  # pragma: no cover
            self._analyzer = AnalyzerEngine()

    def redact_text(self, text: str) -> RedactionResult:
        if not text:
            return RedactionResult(text=text, found=[])

        redacted = text
        found: list[str] = []

        if self._analyzer is not None:  # pragma: no cover - optional dependency path
            results = self._analyzer.analyze(text=redacted, language="en")
            for result in sorted(results, key=lambda r: r.start, reverse=True):
                label = _PRESIDIO_TO_LABEL.get(result.entity_type, result.entity_type)
                redacted = redacted[: result.start] + f"[REDACTED_{label}]" + redacted[result.end :]
                found.append(label)

        for pattern in self._patterns:
            matches = list(pattern.regex.finditer(redacted))
            if matches:
                found.extend([pattern.label] * len(matches))
                redacted = pattern.regex.sub(pattern.placeholder, redacted)

        return RedactionResult(text=redacted, found=found)

    def redact_record_fields(self, record: dict, fields: list[str]) -> tuple[dict, list[str]]:
        """Redact a set of string fields on a dict-shaped record in place (on a copy)."""

        sanitized = dict(record)
        all_found: list[str] = []
        for field_name in fields:
            value = sanitized.get(field_name)
            if isinstance(value, str):
                result = self.redact_text(value)
                sanitized[field_name] = result.text
                all_found.extend(result.found)
        return sanitized, all_found
