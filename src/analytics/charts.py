"""Standalone HTML/PNG analytics report generation with Plotly."""

from __future__ import annotations

from pathlib import Path

import plotly.graph_objects as go
from plotly.subplots import make_subplots

from src.analytics.aggregate import to_dataframe
from src.enrichment.pipeline import EnrichedRecord


def build_dashboard_figure(enriched_records: list[EnrichedRecord]) -> go.Figure:
    df = to_dataframe(enriched_records)

    fig = make_subplots(
        rows=2,
        cols=2,
        subplot_titles=(
            "Risk Score Distribution",
            "Risk Score Over Time",
            "Prompt Injection Risk Labels",
            "Anomalies vs Normal",
        ),
        specs=[[{"type": "histogram"}, {"type": "scatter"}], [{"type": "bar"}, {"type": "pie"}]],
    )

    if df.empty:
        fig.update_layout(title="No records to display")
        return fig

    fig.add_trace(go.Histogram(x=df["risk_score"], name="Risk score"), row=1, col=1)

    sorted_df = df.sort_values("timestamp")
    fig.add_trace(
        go.Scatter(x=sorted_df["timestamp"], y=sorted_df["risk_score"], mode="lines+markers", name="Risk over time"),
        row=1,
        col=2,
    )

    if "prompt_risk_label" in df.columns:
        counts = df["prompt_risk_label"].value_counts()
        fig.add_trace(go.Bar(x=counts.index.astype(str), y=counts.values, name="Prompt risk"), row=2, col=1)

    anomaly_counts = df["is_anomaly"].value_counts()
    fig.add_trace(
        go.Pie(
            labels=["Anomaly" if v else "Normal" for v in anomaly_counts.index],
            values=anomaly_counts.values,
            name="Anomalies",
        ),
        row=2,
        col=2,
    )

    fig.update_layout(
        title="AI & Security Telemetry Risk Dashboard",
        showlegend=False,
        height=800,
        template="plotly_white",
    )
    return fig


def generate_html_report(enriched_records: list[EnrichedRecord], output_path: str | Path) -> Path:
    """Render the risk dashboard to a standalone HTML file and return its path."""

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig = build_dashboard_figure(enriched_records)
    fig.write_html(output_path, include_plotlyjs="cdn")
    return output_path


def generate_png_report(enriched_records: list[EnrichedRecord], output_path: str | Path) -> Path:
    """Render the risk dashboard to a static PNG (requires `kaleido`)."""

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig = build_dashboard_figure(enriched_records)
    fig.write_image(output_path)
    return output_path
