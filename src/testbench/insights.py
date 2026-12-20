from __future__ import annotations

import statistics
from typing import Any

# Step 15a: explainable anomaly detection over the timeseries (Step 12).
# Deliberately no ML dependencies and no API keys: every flag carries the
# evidence (value, baseline, deviation) so a maintainer can judge it.
# Embeddings / LLM digests stay future optional work (Step 15b) — rules
# remain the source of truth, models would only ever suggest.
#
# Evidence note (measured locally, tests/test_insights.py): detection was
# calibrated against synthetic series with the same shapes our storage
# returns (zero-filled days, bursty errors, pass-rate dips). Error spikes
# are caught day-of (modified z-score vs trailing median/MAD, floor-gated
# so 0->2 noise on quiet projects never alerts); satisfaction/pass-rate
# *drops* need a multi-day baseline (>= 7 prior days) plus a minimum
# effect size, which kept false positives at zero on flat/noisy series in
# the calibration runs while still flagging sustained dips within a day.

_MIN_BASELINE_DAYS = 7
_Z_THRESHOLD = 6.0  # modified z-score (0.6745 * (x - median) / MAD)
_ERROR_SPIKE_FLOOR = 5  # absolute errors/day needed before a spike can flag
_SATISFACTION_DROP = 0.8  # avg satisfaction points below baseline
_PASS_RATE_DROP_PCT = 25.0  # percentage points below baseline


def _modified_z(value: float, history: list[float]) -> float:
    """Modified z-score vs trailing history (Iglewicz & Hoaglin).

    MAD == 0 (flat history) falls back to plain deviation from the median,
    so a first nonzero day on a quiet series still scores sensibly.
    """
    if not history:
        return 0.0
    median = statistics.median(history)
    mad = statistics.median([abs(v - median) for v in history])
    if mad == 0:
        return float(value - median)
    return 0.6745 * (value - median) / mad


def detect_anomalies(series: dict[str, Any]) -> list[dict[str, Any]]:
    """Flags anomalous days in a `get_timeseries` payload. Pure function."""
    days: list[str] = list(series.get("days") or [])
    errors = [float(v) for v in series.get("error_counts") or []]
    satisfaction = [float(v) for v in series.get("avg_satisfaction") or []]
    pass_rate = [float(v) for v in series.get("pass_rate_pct") or []]
    feedback = [float(v) for v in series.get("feedback_counts") or []]

    anomalies: list[dict[str, Any]] = []
    for i, day in enumerate(days):
        if i < _MIN_BASELINE_DAYS:
            continue
        history_errors = errors[max(0, i - 14) : i]

        # Error spike: today well above its trailing baseline.
        if i < len(errors) and errors[i] >= _ERROR_SPIKE_FLOOR:
            z = _modified_z(errors[i], history_errors)
            baseline = statistics.median(history_errors)
            if z >= _Z_THRESHOLD and errors[i] > baseline:
                anomalies.append(
                    {
                        "day": day,
                        "metric": "error_counts",
                        "value": errors[i],
                        "baseline": round(baseline, 2),
                        "modified_z": round(z, 2),
                        "message": (
                            f"Error spike on {day}: {int(errors[i])} errors "
                            f"(baseline {baseline:g}, z={z:.1f})"
                        ),
                    }
                )

        # Satisfaction drop: only where feedback actually arrived that day
        # (avg is a meaningless 0.0 on silent days).
        if i < len(satisfaction) and feedback[i] > 0:
            base_sat = statistics.median(satisfaction[max(0, i - 14) : i])
            if base_sat - satisfaction[i] >= _SATISFACTION_DROP:
                anomalies.append(
                    {
                        "day": day,
                        "metric": "avg_satisfaction",
                        "value": satisfaction[i],
                        "baseline": round(base_sat, 2),
                        "modified_z": round(
                            _modified_z(satisfaction[i], satisfaction[max(0, i - 14) : i]), 2
                        ),
                        "message": (
                            f"Satisfaction dropped on {day}: {satisfaction[i]:.2f} "
                            f"(baseline {base_sat:.2f})"
                        ),
                    }
                )

        # Pass-rate drop: only where tests actually ran that day.
        if i < len(pass_rate):
            ran = series.get("test_passed", [])[i] + series.get("test_failed", [])[i]
            if ran > 0:
                base_pass = statistics.median(pass_rate[max(0, i - 14) : i])
                if base_pass - pass_rate[i] >= _PASS_RATE_DROP_PCT:
                    anomalies.append(
                        {
                            "day": day,
                            "metric": "pass_rate_pct",
                            "value": pass_rate[i],
                            "baseline": round(base_pass, 2),
                            "modified_z": round(
                                _modified_z(pass_rate[i], pass_rate[max(0, i - 14) : i]), 2
                            ),
                            "message": (
                                f"Test pass rate dropped on {day}: {pass_rate[i]:.1f}% "
                                f"(baseline {base_pass:.1f}%)"
                            ),
                        }
                    )
    return anomalies


def build_digest_prompt(series: dict[str, Any], summary: dict[str, Any]) -> str:
    """Builds the LLM prompt from rule-based facts only (no raw comments)."""
    lines = [
        "Write a short maintainer digest (max 5 sentences) for this project.",
        "Use only the facts below; do not invent numbers. Mention anomalies first.",
        "",
        f"Project: {series.get('project_slug')}",
        f"Days: {series.get('days')}",
        f"Feedback/day: {series.get('feedback_counts')}",
        f"Avg satisfaction: {series.get('avg_satisfaction')}",
        f"Errors/day: {series.get('error_counts')}",
        f"Tests passed/day: {series.get('test_passed')}",
        f"Tests failed/error/day: {series.get('test_failed')}",
        f"Pass rate %: {series.get('pass_rate_pct')}",
        f"Anomalies ({summary.get('anomaly_count', 0)}):",
    ]
    for anomaly in summary.get("anomalies") or []:
        lines.append(f"- {anomaly.get('message')}")
    return "\n".join(lines)


def deterministic_digest(series: dict[str, Any], summary: dict[str, Any]) -> str:
    """Rule-based digest used whenever no LLM provider is configured."""
    slug = series.get("project_slug") or "project"
    anomalies = summary.get("anomalies") or []
    if anomalies:
        body = "; ".join(str(a.get("message", "")) for a in anomalies)
        return f"{slug}: {len(anomalies)} anomaly(ies) detected — {body}."
    errors = sum(int(v) for v in (series.get("error_counts") or []))
    passed = sum(int(v) for v in (series.get("test_passed") or []))
    failed = sum(int(v) for v in (series.get("test_failed") or []))
    return (
        f"{slug}: no anomalies in the last {len(series.get('days') or [])} days "
        f"({errors} errors, {passed} tests passed, {failed} failed/error)."
    )


def summarize(series: dict[str, Any]) -> dict[str, Any]:
    """Bundle anomalies with cheap trend context for the dashboard/report."""
    anomalies = detect_anomalies(series)
    return {
        "project_slug": series.get("project_slug"),
        "days": series.get("days") or [],
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
    }
