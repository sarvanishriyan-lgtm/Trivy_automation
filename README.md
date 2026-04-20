# trivy-automation

Python toolkit for **AWS ECR image discovery**, **Trivy scanning**, and a **Streamlit security dashboard**. Designed for modular growth and later Docker / CI deployment.

## Layout

```
trivy-automation/
├── src/trivy_automation/
│   ├── config.py              # Settings (env / .env)
│   ├── models.py              # Shared schemas
│   ├── ecr_discovery.py       # boto3 ECR listing by prefix
│   ├── registry_auth.py       # docker login to ECR
│   ├── trivy_runner.py        # Trivy subprocess wrapper
│   ├── report_store.py        # Append-only JSONL report
│   ├── scanner_service.py     # Phase 1 orchestration
│   ├── cli_scan.py            # CLI entry
│   └── dashboard/
│       ├── app.py             # Streamlit UI
│       ├── analytics.py       # Load / flatten / filter
│       └── launch.py          # `trivy-dashboard` wrapper
├── data/                      # Default report path (gitignored JSONL)
├── docker/
├── docker-compose.yml
├── pyproject.toml
└── requirements.txt
```

## Prerequisites

- Python 3.10+
- AWS credentials with `ecr:DescribeRepositories`, `ecr:DescribeImages`, `ecr:GetAuthorizationToken` (and STS read for identity)
- [Trivy](https://github.com/aquasecurity/trivy) on `PATH`
- Docker (for `trivy image` against private ECR) and AWS CLI (used for `docker login` to ECR)

## Install

```bash
cd trivy-automation
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
```

Copy `.env.example` to `.env` and set `AWS_REGION`, optional `AWS_PROFILE`, and `ECR_ENV_PREFIXES` (comma-separated repository name prefixes, e.g. `staging/,dev/,prod/`).

## Phase 1 — Scanner

Repositories are matched if their **ECR repository name** starts with any configured prefix (for example `staging/`, `dev/`, `prod/`). Each **tagged** image becomes one URI in an in-memory list; the scanner loops images and runs:

`trivy image --format json --quiet <image_uri>`

Each result (or error) is **appended** as one JSON line to `REPORT_PATH` (default `data/scans.jsonl`).

```bash
# List images only (no Trivy)
trivy-scan --list-only

# Full scan loop
trivy-scan

# Debug logging
trivy-scan -v
```

Set `SKIP_ECR_DOCKER_LOGIN=true` only if you already have registry auth (not typical for fresh ECR pulls).

## Phase 2 — Dashboard

```bash
trivy-dashboard
# equivalent:
streamlit run src/trivy_automation/dashboard/app.py
```

The UI reads the JSONL report, shows totals, severity breakdowns, charts, filters (environment, severity, text search), and **CSV export** for the filtered table.

## Docker (optional)

```bash
docker compose up dashboard
# scanner (needs Docker socket + AWS env); profile "scan"
docker compose --profile scan run --rm scanner
```

## JSONL schema (per line)

Each line is a `ScanRecord`: metadata plus either `trivy` (full Trivy JSON object) or `scan_error` (string).

## License

Use and adapt within your organization as needed.
