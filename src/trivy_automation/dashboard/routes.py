from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates

from trivy_automation.dashboard.charts import environment_stacked_chart, severity_bar_chart
from trivy_automation.dashboard.service import (
    DashboardSnapshot,
    default_report_path,
    display_columns,
    filtered_frame,
    load_snapshot,
)
from trivy_automation.dashboard.analytics import severity_summary

router = APIRouter()

_templates: Jinja2Templates | None = None


def _templates() -> Jinja2Templates:
    global _templates
    if _templates is None:
        _templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
    return _templates


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


def _snapshot_for_path(report_path: str | None) -> DashboardSnapshot:
    p = Path(report_path).expanduser() if report_path else default_report_path()
    return load_snapshot(p)


@router.get("/", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    report: str | None = Query(default=None, description="Path to JSONL report"),
    env: list[str] | None = Query(default=None),
    severity: list[str] | None = Query(default=None),
    q: str = Query(default=""),
) -> HTMLResponse:
    templates = _templates()
    snap = _snapshot_for_path(report)

    env_filter = env if env else None
    sev_filter = severity if severity else None
    filtered = filtered_frame(snap, environments=env_filter, severities=sev_filter, search=q)

    vuln_only = filtered[filtered["severity"] != "SCAN_ERROR"] if not filtered.empty else filtered
    filtered_vuln_count = int(len(vuln_only))

    sev_filtered = severity_summary(filtered)
    chart_severity = severity_bar_chart(filtered)
    chart_env = environment_stacked_chart(filtered)

    cols = display_columns()
    table_df = filtered[cols] if not filtered.empty else filtered

    context = {
        "request": request,
        "snap": snap,
        "report_path_str": str(snap.report_path),
        "env_options": snap.env_options(),
        "severity_options": snap.severity_options(),
        "selected_env": env or [],
        "selected_severity": severity or [],
        "search_q": q,
        "filtered_vuln_count": filtered_vuln_count,
        "sev_filtered": sev_filtered,
        "table_rows": table_df.to_dict(orient="records") if not table_df.empty else [],
        "chart_severity_json": json.dumps(chart_severity),
        "chart_env_json": json.dumps(chart_env),
        "has_data": bool(snap.records),
    }
    return templates.TemplateResponse("dashboard.html", context)


@router.get("/export.csv")
async def export_csv(
    report: str | None = Query(default=None),
    env: list[str] | None = Query(default=None),
    severity: list[str] | None = Query(default=None),
    q: str = Query(default=""),
) -> Response:
    snap = _snapshot_for_path(report)
    filtered = filtered_frame(
        snap,
        environments=env if env else None,
        severities=severity if severity else None,
        search=q,
    )
    cols = display_columns()
    buf = StringIO()
    (filtered[cols] if not filtered.empty else filtered).to_csv(buf, index=False)
    body = buf.getvalue().encode("utf-8")
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="trivy_filtered_export.csv"'},
    )
