from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def _app_path() -> Path:
    return Path(__file__).resolve().parent / "app.py"


def cli() -> None:
    """Launch Streamlit dashboard (``trivy-dashboard`` console script)."""
    app = _app_path()
    cmd = [sys.executable, "-m", "streamlit", "run", str(app), *sys.argv[1:]]
    raise SystemExit(subprocess.call(cmd, env=os.environ.copy()))
