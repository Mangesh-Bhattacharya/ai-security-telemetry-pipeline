# Contributing

Thanks for your interest. This project is a reference implementation of a
redact-before-enrich telemetry pipeline, so contributions that keep that
discipline intact are the most valuable.

## Development setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
pytest
ruff check src tests
bandit -r src -ll
```

Tests mock every external call, so no API keys are needed.

## Guidelines

- Never commit real secrets, real personal data, or real telemetry.
  Test fixtures must use obviously synthetic values, built by
  concatenation where a literal would trip secret scanners.
- New redaction patterns need a regression test showing the value is
  redacted and labelled correctly, plus a clean-text check that the
  pattern does not over-match.
- Keep the offline/mock path working: enrichment must degrade
  gracefully without network access or API keys.
- Small, focused pull requests with the test output in the description
  are easiest to review.
