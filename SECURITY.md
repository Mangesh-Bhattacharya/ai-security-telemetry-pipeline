# Security Policy

This is a defensive reference implementation: it redacts PII and secrets
from telemetry before enrichment, and runs offline with mock data by
default. It is not wired to production infrastructure.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
private vulnerability reporting for this repository (Security tab ->
Report a vulnerability) rather than opening a public issue. Include the
affected file, a minimal synthetic reproduction (never a real secret or
real personal data), and the impact you observed.

In scope: redaction bypasses (a secret or PII pattern that reaches the
enrichment step unredacted), prompt-injection scoring bypasses, and
unsafe handling of untrusted telemetry input.

## Supported versions

Only the latest commit on `main` is supported. Fixes land on `main`;
there are no maintained release branches.
