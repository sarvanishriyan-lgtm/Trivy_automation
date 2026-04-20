from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd

from trivy_automation.config import get_settings
from trivy_automation.dashboard.analytics import (
    apply_filters,
    load_jsonl,
    severity_summary,
    vulnerabilities_flat,
)


@dataclass(frozen=True)
class DashboardSnapshot:
    """Precomputed view model for the dashboard page."""

    records: list[dict[str, Any]]
    df_all: pd.DataFrame
    report_path: Path

    @property
    def scan_record_count(self) -> int:
        return len(self.records)

    @property
    def unique_image_count(self) -> int:
        return len({r.get("image_uri") for r in self.records if r.get("image_uri")})

    @property
    def failed_scan_count(self) -> int:
        return sum(1 for r in self.records if r.get("scan_error"))

    @property
    def total_vulnerabilities_all(self) -> int:
        if self.df_all.empty:
            return 0
        return int(len(self.df_all[self.df_all["severity"] != "SCAN_ERROR"]))

    def env_options(self) -> list[str]:
        if self.df_all.empty or "environment" not in self.df_all.columns:
            return []
        return sorted(self.df_all["environment"].dropna().astype(str).unique().tolist())

    def severity_options(self) -> list[str]:
        if self.df_all.empty or "severity" not in self.df_all.columns:
            return []
        return sorted(self.df_all["severity"].dropna().astype(str).unique().tolist())


def default_report_path() -> Path:
    try:
        return Path(get_settings().report_path)
    except Exception:
        return Path("data/scans.jsonl")


def load_snapshot(path: Path | None = None) -> DashboardSnapshot:
    p = Path(path) if path is not None else default_report_path()
    records = load_jsonl(p)
    df = vulnerabilities_flat(records)
    return DashboardSnapshot(records=records, df_all=df, report_path=p)


def filtered_frame(
    snap: DashboardSnapshot,
    *,
    environments: list[str] | None,
    severities: list[str] | None,
    search: str,
) -> pd.DataFrame:
    return apply_filters(
        snap.df_all,
        environments=environments,
        severities=severities,
        search=search,
    )


def display_columns() -> list[str]:
    return [
        "scanned_at",
        "environment",
        "image_uri",
        "severity",
        "vulnerability_id",
        "pkg_name",
        "installed_version",
        "title",
        "primary_url",
    ]
