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
    # AKIA = long-lived IAM user key, ASIA = temporary STS session key.
    _pattern("AWS_ACCESS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _pattern("AWS_SECRET_KEY", r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"),
    # Classic gh[pousr]_ tokens plus fine-grained github_pat_ tokens
    # (GitHub credential types reference, docs.github.com).
    _pattern("GITHUB_TOKEN", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    _pattern("ANTHROPIC_API_KEY", r"\bsk-ant-[A-Za-z0-9\-]{20,}\b"),
    # Legacy sk- keys plus scoped sk-proj- / sk-svcacct- / sk-admin- keys,
    # whose hyphenated scope tag the legacy pattern alone would miss.
    # The (?!ant-) guard keeps Anthropic keys labelled as Anthropic.
    _pattern("OPENAI_API_KEY", r"\bsk-(?!ant-)(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}"),
    _pattern("SLACK_TOKEN", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    # Bare JWTs (base64url header.payload.signature, header JSON starts
    # "eyJ") leak when they appear without a "Bearer" prefix; checked
    # before the generic bearer pattern so they are labelled as JWTs.
    _pattern("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    # Google API keys are "AIza" plus 35 url-safe characters.
    _pattern("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    # Stripe secret/restricted keys (publishable pk_ keys are not secrets
    # and are deliberately not matched) and webhook signing secrets.
    _pattern("STRIPE_SECRET_KEY", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    _pattern("STRIPE_WEBHOOK_SECRET", r"\bwhsec_[A-Za-z0-9]{16,}\b"),
    # GitLab personal access tokens and npm automation/access tokens.
    _pattern("GITLAB_TOKEN", r"\bglpat-[A-Za-z0-9\-_]{20,}\b"),
    _pattern("NPM_TOKEN", r"\bnpm_[A-Za-z0-9]{36}\b"),
    # Hugging Face access tokens, SendGrid API keys, Shopify access
    # tokens, Slack app-level tokens and incoming-webhook URLs (the URL
    # itself is the credential), and PyPI API tokens.
    _pattern("HUGGINGFACE_TOKEN", r"\bhf_[A-Za-z0-9]{34,}\b"),
    _pattern("SENDGRID_API_KEY", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    _pattern("SHOPIFY_TOKEN", r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b"),
    _pattern("SLACK_APP_TOKEN", r"\bxapp-\d-[A-Za-z0-9-]{10,}\b"),
    _pattern(
        "SLACK_WEBHOOK_URL",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{24}\b",
    ),
    _pattern("PYPI_TOKEN", r"\bpypi-[A-Za-z0-9_-]{50,}\b"),
    _pattern("GENERIC_BEARER_TOKEN", r"(?i)bearer\s+[A-Za-z0-9\-_.]{20,}"),
    _pattern("PRIVATE_KEY_BLOCK", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
    # PII
    _pattern("SSN", r"\b\d{3}-\d{2}-\d{4}\b"),
    _pattern("EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    _pattern("CREDIT_CARD", r"\b(?:\d[ -]*?){13,16}\b"),
    _pattern("IPV4", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    _pattern("PHONE", r"\b\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
]
