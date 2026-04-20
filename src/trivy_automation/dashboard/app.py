from __future__ import annotations

from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from trivy_automation.config import get_settings
from trivy_automation.dashboard.analytics import (
    apply_filters,
    load_jsonl,
    severity_summary,
    vulnerabilities_flat,
)

st.set_page_config(
    page_title="Trivy Automation",
    layout="wide",
    initial_sidebar_state="expanded",
)

_DASH_CSS = """
<style>
  .block-container { padding-top: 1.2rem; max-width: 1400px; }
  div[data-testid="stMetricValue"] { font-size: 1.75rem; font-weight: 700; letter-spacing: -0.02em; }
  div[data-testid="stMetricLabel"] { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.08em; opacity: 0.85; }
  .hero {
    font-size: 1.85rem;
    font-weight: 700;
    margin-bottom: 0.15rem;
    color: #e8f1ff;
  }
  .subhero { color: #9fb0c9; font-size: 0.95rem; margin-bottom: 1rem; }
  .card {
    background: linear-gradient(145deg, #121a26 0%, #0f141d 100%);
    border: 1px solid #1f2a3d;
    border-radius: 12px;
    padding: 0.75rem 1rem;
  }
</style>
"""


@st.cache_data(show_spinner=False)
def _load_all(report_path: str) -> tuple[list[dict], pd.DataFrame]:
    path = Path(report_path)
    records = load_jsonl(path)
    df = vulnerabilities_flat(records)
    return records, df


def _default_report_path() -> str:
    try:
        return str(get_settings().report_path)
    except Exception:
        return "data/scans.jsonl"


def main() -> None:
    st.markdown(_DASH_CSS, unsafe_allow_html=True)
    st.markdown('<p class="hero">Security posture</p>', unsafe_allow_html=True)
    st.markdown(
        '<p class="subhero">ECR image scans · Trivy results · Live filters & export</p>',
        unsafe_allow_html=True,
    )

    with st.sidebar:
        st.markdown("### Data")
        report_path = st.text_input("Report file (JSONL)", value=_default_report_path())
        if st.button("Reload data", use_container_width=True):
            _load_all.clear()

    try:
        records, df_all = _load_all(report_path)
    except Exception as exc:
        st.error(f"Could not load report: {exc}")
        return

    if not records:
        st.warning("No scan records found. Run **trivy-scan** after configuring AWS and ECR prefixes.")
        return

    scan_records = len(records)
    unique_images = len({r.get("image_uri") for r in records if r.get("image_uri")})
    failed_scans = sum(1 for r in records if r.get("scan_error"))

    vuln_df = df_all[df_all["severity"] != "SCAN_ERROR"].copy() if not df_all.empty else df_all
    total_vulns = int(len(vuln_df))

    sev = severity_summary(df_all)
    env_options = sorted(df_all["environment"].dropna().unique().tolist()) if not df_all.empty else []
    sev_options = sorted(df_all["severity"].dropna().unique().tolist()) if not df_all.empty else []

    with st.sidebar:
        st.markdown("### Filters")
        env_pick = st.multiselect("Environment", options=env_options, default=env_options)
        sev_pick = st.multiselect("Severity", options=sev_options, default=sev_options)
        search = st.text_input("Search (image / package / CVE)", value="")

    filtered = apply_filters(df_all, environments=env_pick or None, severities=sev_pick or None, search=search)

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        st.metric("Scan records", f"{scan_records:,}")
    with c2:
        st.metric("Unique images", f"{unique_images:,}")
    with c3:
        st.metric("Vulnerabilities (view)", f"{len(filtered[filtered['severity'] != 'SCAN_ERROR']):,}")
    with c4:
        st.metric("Failed scans", f"{failed_scans:,}")
    with c5:
        st.metric("Total in report", f"{total_vulns:,}")

    st.markdown("---")
    r1, r2 = st.columns((1.1, 1.0), gap="large")

    with r1:
        st.markdown("#### Severity distribution (filtered)")
        fv = filtered[filtered["severity"] != "SCAN_ERROR"].copy()
        if fv.empty:
            st.info("No vulnerability rows for current filters.")
        else:
            order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
            counts = fv["severity"].value_counts().reindex(order, fill_value=0).reset_index()
            counts.columns = ["severity", "count"]
            fig = px.bar(
                counts,
                x="severity",
                y="count",
                color="severity",
                color_discrete_map={
                    "CRITICAL": "#ff5c5c",
                    "HIGH": "#ff9f43",
                    "MEDIUM": "#54a0ff",
                    "LOW": "#1dd1a1",
                    "UNKNOWN": "#8395a7",
                },
                template="plotly_dark",
            )
            fig.update_layout(showlegend=False, margin=dict(l=10, r=10, t=30, b=10), height=360)
            fig.update_xaxes(categoryorder="array", categoryarray=order)
            st.plotly_chart(fig, use_container_width=True)

    with r2:
        st.markdown("#### Findings by environment (filtered)")
        fv2 = filtered[filtered["severity"] != "SCAN_ERROR"].copy()
        if fv2.empty:
            st.info("No vulnerability rows for current filters.")
        else:
            pivot = (
                fv2.groupby(["environment", "severity"], dropna=False)
                .size()
                .reset_index(name="count")
            )
            fig2 = px.bar(
                pivot,
                x="environment",
                y="count",
                color="severity",
                barmode="stack",
                template="plotly_dark",
                color_discrete_map={
                    "CRITICAL": "#ff5c5c",
                    "HIGH": "#ff9f43",
                    "MEDIUM": "#54a0ff",
                    "LOW": "#1dd1a1",
                    "UNKNOWN": "#8395a7",
                },
            )
            fig2.update_layout(margin=dict(l=10, r=10, t=30, b=10), height=360, legend_title_text="")
            st.plotly_chart(fig2, use_container_width=True)

    st.markdown("---")
    st.markdown("#### Executive summary (filtered vulnerabilities)")
    sf = severity_summary(filtered)
    cols = st.columns(4)
    cols[0].metric("Critical", f"{sf['CRITICAL']:,}")
    cols[1].metric("High", f"{sf['HIGH']:,}")
    cols[2].metric("Medium", f"{sf['MEDIUM']:,}")
    cols[3].metric("Low", f"{sf['LOW']:,}")

    st.markdown("#### Detailed findings")
    display_cols = [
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
    show = filtered[display_cols] if not filtered.empty else filtered
    st.dataframe(show, use_container_width=True, height=420)

    csv_bytes = show.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="Download filtered results (CSV)",
        data=csv_bytes,
        file_name="trivy_filtered_export.csv",
        mime="text/csv",
        use_container_width=False,
    )


if __name__ == "__main__":
    main()
