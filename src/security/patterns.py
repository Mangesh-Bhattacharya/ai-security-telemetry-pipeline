"""Regex library for PII and secret detection.

This is the zero-dependency fallback sanitizer. When `presidio-analyzer` is
installed, `RedactionEngine` prefers it for PII (names, addresses, phone
numbers) and still runs these patterns for secrets, since Presidio has no
opinion on API keys or cloud tokens.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class RedactionPattern:
    label: str
    regex: re.Pattern[str]
    placeholder: str


def _pattern(label: str, expression: str) -> RedactionPattern:
    return RedactionPattern(
        label=label,
        regex=re.compile(expression),
        placeholder=f"[REDACTED_{label}]",
    )


PATTERNS: list[RedactionPattern] = [
    # Secrets / credentials — checked before PII so a key embedded in an
    # email-shaped string still gets flagged as a secret first.
    _pattern("AWS_ACCESS_KEY", r"\bAKIA[0-9A-Z]{16}\b"),
    _pattern("AWS_SECRET_KEY", r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"),
    _pattern("GITHUB_TOKEN", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    _pattern("OPENAI_API_KEY", r"\bsk-[A-Za-z0-9]{20,}\b"),
    _pattern("ANTHROPIC_API_KEY", r"\bsk-ant-[A-Za-z0-9\-]{20,}\b"),
    _pattern("SLACK_TOKEN", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    _pattern("GENERIC_BEARER_TOKEN", r"(?i)bearer\s+[A-Za-z0-9\-_.]{20,}"),
    _pattern("PRIVATE_KEY_BLOCK", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
    # PII
    _pattern("SSN", r"\b\d{3}-\d{2}-\d{4}\b"),
    _pattern("EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    _pattern("CREDIT_CARD", r"\b(?:\d[ -]*?){13,16}\b"),
    _pattern("IPV4", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    _pattern("PHONE", r"\b\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
]
