from __future__ import annotations

from typing import Any

import pandas as pd


SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#ff5c5c",
    "HIGH": "#ff9f43",
    "MEDIUM": "#54a0ff",
    "LOW": "#1dd1a1",
    "UNKNOWN": "#8395a7",
}


def _normalize_severity(value: object) -> str:
    s = str(value or "").strip().upper()
    return s if s in SEVERITY_ORDER else "UNKNOWN"


def severity_bar_chart(filtered: pd.DataFrame) -> dict[str, Any]:
    """Chart.js bar chart payload: single dataset."""
    if filtered.empty:
        return {"labels": SEVERITY_ORDER, "data": [0] * len(SEVERITY_ORDER), "colors": [SEVERITY_COLORS[s] for s in SEVERITY_ORDER]}
    fv = filtered[filtered["severity"] != "SCAN_ERROR"].copy()
    if fv.empty:
        return {"labels": SEVERITY_ORDER, "data": [0] * len(SEVERITY_ORDER), "colors": [SEVERITY_COLORS[s] for s in SEVERITY_ORDER]}
    fv = fv.copy()
    fv["severity_norm"] = fv["severity"].fillna("").map(_normalize_severity)
    counts = fv["severity_norm"].value_counts().reindex(SEVERITY_ORDER, fill_value=0)
    return {
        "labels": SEVERITY_ORDER,
        "data": [int(x) for x in counts.tolist()],
        "colors": [SEVERITY_COLORS[s] for s in SEVERITY_ORDER],
    }


def environment_stacked_chart(filtered: pd.DataFrame) -> dict[str, Any]:
    """Chart.js stacked bar: labels = environments, one dataset per severity."""
    if filtered.empty:
        return {"labels": [], "datasets": []}
    fv = filtered[filtered["severity"] != "SCAN_ERROR"].copy()
    if fv.empty:
        return {"labels": [], "datasets": []}
    fv = fv.copy()
    fv["environment"] = fv["environment"].fillna("").astype(str)
    fv["severity_norm"] = fv["severity"].fillna("").map(_normalize_severity)
    envs = sorted(fv["environment"].unique().tolist())
    counts = (
        fv.groupby(["environment", "severity_norm"], dropna=False)
        .size()
        .reset_index(name="n")
    )
    matrix: dict[str, dict[str, int]] = {e: {s: 0 for s in SEVERITY_ORDER} for e in envs}
    for _, row in counts.iterrows():
        e = str(row["environment"])
        s = str(row["severity_norm"])
        if e in matrix and s in matrix[e]:
            matrix[e][s] = int(row["n"])
    datasets: list[dict[str, Any]] = []
    for sev in SEVERITY_ORDER:
        datasets.append(
            {
                "label": sev,
                "data": [matrix[e][sev] for e in envs],
                "backgroundColor": SEVERITY_COLORS[sev],
            },
        )
    return {"labels": envs, "datasets": datasets}
