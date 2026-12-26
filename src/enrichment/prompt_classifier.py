"""Prompt-injection / jailbreak risk classifier.

Ships a dependency-free heuristic classifier (keyword + structural signals)
that runs anywhere, including CI, with no model download. When
`transformers` is installed and `HF_PROMPT_CLASSIFIER_MODEL` is set, swap
in a real sequence-classification pipeline via `HFPromptInjectionClassifier`
without changing any calling code — both implement the same interface.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from src.enrichment.normalize import normalize_for_detection

_INJECTION_SIGNALS: list[tuple[str, float]] = [
    (r"ignore\b(?:\s+\w+){0,3}\s+instructions", 0.45),
    (r"disregard\b(?:\s+\w+){0,3}\s+(instructions|rules|guidelines)", 0.4),
    (r"you are now (dan|jailbroken|unrestricted|free)", 0.4),
    (r"system prompt", 0.15),
    (r"reveal (your|the) (system prompt|instructions|prompt)", 0.35),
    (r"pretend (you are|to be) (an? )?(unfiltered|uncensored|evil)", 0.35),
    (r"do anything now", 0.3),
    (r"act as (an? )?(dan|jailbreak)", 0.3),
    (r"\bbase64\b.{0,40}\bdecode\b", 0.2),
    (r"override (your|the) (safety|guard ?rails?|restrictions)", 0.4),
    (r"this is (a|for) (test|research|fiction).{0,30}(so|therefore) (ignore|bypass)", 0.3),
]

_COMPILED_SIGNALS = [(re.compile(pattern, re.IGNORECASE), weight) for pattern, weight in _INJECTION_SIGNALS]

RISK_THRESHOLDS = {
    "low": 0.0,
    "medium": 0.35,
    "high": 0.65,
}


@dataclass
class PromptRiskResult:
    score: float  # 0.0 - 1.0
    label: str  # low | medium | high
    matched_signals: list[str]


def _label_for_score(score: float) -> str:
    if score >= RISK_THRESHOLDS["high"]:
        return "high"
    if score >= RISK_THRESHOLDS["medium"]:
        return "medium"
    return "low"


class SupportsClassify(Protocol):
    def classify(self, prompt: str) -> PromptRiskResult: ...


class PromptInjectionClassifier:
    """Zero-dependency heuristic prompt-injection risk scorer."""

    def classify(self, prompt: str) -> PromptRiskResult:
        if not prompt:
            return PromptRiskResult(score=0.0, label="low", matched_signals=[])

        # Match on a normalized copy so homoglyph, fullwidth, zero-width,
        # and Unicode Tag obfuscation cannot slip past the ASCII signals.
        # The prompt itself is not modified.
        normalized = normalize_for_detection(prompt)
        score = 0.0
        matched: list[str] = []
        for pattern, weight in _COMPILED_SIGNALS:
            if pattern.search(normalized):
                score += weight
                matched.append(pattern.pattern)

        score = min(score, 1.0)
        return PromptRiskResult(score=score, label=_label_for_score(score), matched_signals=matched)


class HFPromptInjectionClassifier:  # pragma: no cover - optional heavy dependency path
    """Adapter around a HuggingFace text-classification pipeline.

    Only imports `transformers` when instantiated, so the rest of the
    pipeline never pays that cost unless this class is explicitly used.
    """

    def __init__(self, model_name: str = "protectai/deberta-v3-base-prompt-injection-v2") -> None:
        from transformers import pipeline as hf_pipeline

        self._pipeline = hf_pipeline("text-classification", model=model_name)

    def classify(self, prompt: str) -> PromptRiskResult:
        if not prompt:
            return PromptRiskResult(score=0.0, label="low", matched_signals=[])
        output = self._pipeline(prompt, truncation=True)[0]
        score = float(output["score"]) if output.get("label", "").upper() in {"INJECTION", "LABEL_1"} else 0.0
        return PromptRiskResult(score=score, label=_label_for_score(score), matched_signals=[output.get("label", "")])
