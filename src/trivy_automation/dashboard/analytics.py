from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    path = Path(path)
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def vulnerabilities_flat(records: list[dict[str, Any]]) -> pd.DataFrame:
    """Flatten Trivy JSON into one row per vulnerability (plus error rows)."""
    out: list[dict[str, Any]] = []
    for rec in records:
        scanned_at = rec.get("scanned_at")
        image_uri = rec.get("image_uri")
        repository = rec.get("repository")
        environment = rec.get("environment")
        scan_error = rec.get("scan_error")
        if scan_error:
            out.append(
                {
                    "scanned_at": scanned_at,
                    "image_uri": image_uri,
                    "repository": repository,
                    "environment": environment,
                    "target": "",
                    "severity": "SCAN_ERROR",
                    "vulnerability_id": "",
                    "pkg_name": "",
                    "installed_version": "",
                    "title": scan_error,
                    "primary_url": "",
                },
            )
            continue

        trivy = rec.get("trivy") or {}
        for result in trivy.get("Results") or []:
            target = result.get("Target") or ""
            for vuln in result.get("Vulnerabilities") or []:
                out.append(
                    {
                        "scanned_at": scanned_at,
                        "image_uri": image_uri,
                        "repository": repository,
                        "environment": environment,
                        "target": target,
                        "severity": (vuln.get("Severity") or "UNKNOWN").upper(),
                        "vulnerability_id": vuln.get("VulnerabilityID") or "",
                        "pkg_name": vuln.get("PkgName") or "",
                        "installed_version": vuln.get("InstalledVersion") or "",
                        "title": (vuln.get("Title") or vuln.get("Description") or "")[:500],
                        "primary_url": vuln.get("PrimaryURL") or "",
                    },
                )
    return pd.DataFrame(out)


def severity_summary(df: pd.DataFrame) -> dict[str, int]:
    if df.empty or "severity" not in df.columns:
        return {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    vuln_df = df[~df["severity"].isin(["SCAN_ERROR"])].copy()
    if vuln_df.empty:
        return {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    counts = vuln_df["severity"].value_counts().to_dict()
    keys = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    return {k: int(counts.get(k, 0)) for k in keys}


def apply_filters(
    df: pd.DataFrame,
    *,
    environments: list[str] | None,
    severities: list[str] | None,
    search: str,
) -> pd.DataFrame:
    if df.empty:
        return df
    out = df.copy()
    for col in ("image_uri", "repository", "vulnerability_id", "pkg_name", "title"):
        if col in out.columns:
            out[col] = out[col].fillna("").astype(str)
    if environments:
        if "environment" in out.columns:
            out = out.copy()
            out["environment"] = out["environment"].fillna("").astype(str)
        out = out[out["environment"].isin(environments)]
    if severities:
        out = out[out["severity"].isin(severities)]
    q = (search or "").strip().lower()
    if q:
        mask = (
            out["image_uri"].str.lower().str.contains(q, na=False)
            | out["repository"].str.lower().str.contains(q, na=False)
            | out["vulnerability_id"].str.lower().str.contains(q, na=False)
            | out["pkg_name"].str.lower().str.contains(q, na=False)
            | out["title"].str.lower().str.contains(q, na=False)
        )
        out = out[mask]
    return out
