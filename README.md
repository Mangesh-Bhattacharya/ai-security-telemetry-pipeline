# AI & Security Telemetry Enrichment Pipeline

![CI](https://github.com/Mangesh-Bhattacharya/ai-security-telemetry-pipeline/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Coverage](https://img.shields.io/badge/coverage-%3E85%25-brightgreen)

A production-shaped Python pipeline that ingests raw telemetry — LLM prompt/response
traces and network payload logs — redacts PII and secrets before anything leaves
the process, enriches the rest with threat intelligence and prompt-injection risk
scoring, and rolls it all up into an automated risk dashboard.

## Why This Exists

Security and AI teams both generate high-volume, sensitive telemetry: SOC network
logs on one side, LLM application traces on the other. Both need the same
discipline before they touch a third-party API — validate the shape, strip what
shouldn't leave the boundary, then enrich and analyze. This is a reference
implementation of that discipline, built to be read end-to-end in one sitting:
schema validation catches malformed input, a zero-trust redaction engine runs
*before* dispatch (not after), enrichment degrades gracefully to mock data
offline, and everything is covered by tests that mock every external call — so
`pytest` never needs a live API key.

It's a portfolio project: a runnable demo of the pattern, not a service wired to
production infrastructure.

## Architecture

```mermaid
flowchart LR
    subgraph Ingest["1. Ingestion"]
        A[JSON / CSV telemetry] --> B[Pydantic schema validation]
        B -->|reject| B1[(Rejected rows)]
    end

    subgraph Secure["2. Security Engine"]
        B -->|accepted| C[PII / secret redaction]
        C -.zero-trust boundary.-> D
    end

    subgraph Enrich["3. Async Enrichment"]
        D[Threat intel lookup<br/>AbuseIPDB-style, async + backoff]
        E[Prompt-injection risk classifier]
        D --> F
        E --> F
    end

    subgraph Analyze["4. Analytics"]
        F[Risk aggregation<br/>pandas] --> G[Plotly HTML/PNG dashboard]
    end

    C --> D
    C --> E

    style Secure fill:#3d1f1f,stroke:#e06c75
    style Enrich fill:#1f2d3d,stroke:#61afef
```

## Threat Model

| Asset | Threat | Mitigation |
| --- | --- | --- |
| Raw telemetry (prompts, payloads) | PII/secrets leak to a third-party enrichment API | Redaction runs before any `httpx` dispatch (see [`src/security/redaction.py`](src/security/redaction.py)); regex + optional Presidio |
| Threat intel / model API keys | Credential exposure in logs or source | Loaded only via `python-dotenv`/env vars, never hardcoded; `.env` is git-ignored |
| Enrichment API outage or rate limit | Pipeline stalls or crashes mid-batch | Exponential backoff (`src/enrichment/clients.py`) with a deterministic mock fallback so the batch always completes |
| Malformed/malicious input records | Bad data corrupts downstream analytics | Pydantic v2 schemas with `extra="forbid"` reject unknown shapes per-row without failing the whole batch |
| LLM prompts containing injection/jailbreak attempts | Downstream model manipulation | Heuristic + pluggable HuggingFace classifier flags risk before the prompt is used elsewhere (`src/enrichment/prompt_classifier.py`) |
| CI supply chain | Vulnerable dependencies or unsafe code merged | `bandit` SAST + `ruff` lint gate every PR (`.github/workflows/ci.yml`) |

## Repository Structure

```
src/
  ingestion/    # Pydantic schemas + JSON/CSV batch loader
  security/     # Redaction engine + secret/PII regex patterns
  enrichment/   # Async threat intel client + prompt-injection classifier
  analytics/    # pandas aggregation + Plotly report generation
  pipeline.py   # CLI entry point wiring the four stages together
tests/          # pytest suite, >85% coverage, all HTTP calls mocked
data/samples/   # Example telemetry batch for local runs
.github/workflows/ci.yml   # ruff + bandit + pytest-cov on every push/PR
project_board_schema.json  # Agile epics/stories for a GitHub Project board
scripts/create_project_board.sh  # gh CLI script to populate that board
```

## Setup

```bash
git clone https://github.com/Mangesh-Bhattacharya/ai-security-telemetry-pipeline.git
cd ai-security-telemetry-pipeline
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env   # optional: fill in real API keys, or leave blank for mock mode
```

Run the pipeline against the bundled sample data:

```bash
python -m src.pipeline data/samples/sample_logs.json --report reports/dashboard.html
```

This prints an ingestion summary and a JSON risk report to stdout, then writes a
standalone interactive dashboard to `reports/dashboard.html` — open it in any
browser, no server required.

### Running tests, lint, and SAST

```bash
pytest --cov=src --cov-report=term-missing
ruff check src tests
bandit -r src
```

## Sample Analytics Output

`generate_html_report` renders a four-panel dashboard: risk score distribution,
risk over time, prompt-injection risk labels, and an anomaly/normal split. Run
the pipeline locally and open `reports/dashboard.html` to see it against the
bundled sample data — it includes one clean prompt, one prompt-injection
attempt, one leaked AWS key, and one leaked Anthropic key, so all four panels
have signal.

## Extending This

- **Real threat intel**: set `ABUSEIPDB_API_KEY` in `.env` — the client
  switches from deterministic mock scores to live lookups with no code change.
- **Real prompt-injection model**: set `HF_PROMPT_CLASSIFIER_MODEL` and swap in
  `HFPromptInjectionClassifier` from `src/enrichment/prompt_classifier.py`,
  which wraps any HuggingFace text-classification pipeline behind the same
  interface as the built-in heuristic classifier.
- **A second threat intel source**: add a `VirusTotalClient` alongside
  `ThreatIntelClient` in `src/enrichment/clients.py` and blend both scores in
  `EnrichedRecord.risk_score`.

## GitHub Project Board

[`project_board_schema.json`](project_board_schema.json) defines the epics and
user stories shown in this project's Backlog/In Progress/Done columns.
[`scripts/create_project_board.sh`](scripts/create_project_board.sh) uses the
GitHub CLI's `gh project` commands to recreate that board from scratch:

```bash
OWNER=Mangesh-Bhattacharya REPO=ai-security-telemetry-pipeline ./scripts/create_project_board.sh
```

## License

MIT — see [LICENSE](LICENSE).
