# SupplyShield

SupplyShield is a defensive software supply chain security scanner. Its CLI
analyzes local projects or public GitHub repositories for dependency,
vulnerability, secret exposure, and Dockerfile risks. Findings remain local,
and detected secret values are masked before they enter results or reports.

## MVP Features

- Parse npm dependencies from `package.json`
- Parse Python dependencies from `requirements.txt`
- Query the OSV API for pinned dependency versions
- Detect common secret patterns and high-entropy strings locally
- Check Dockerfiles for six common security issues
- Calculate a configurable risk score
- Generate JSON, Markdown, and CycloneDX-like SBOM JSON output
- Continue with partial results when an analyzer or OSV request fails

## Requirements

- Python 3.11+
- Git, when scanning a GitHub URL

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

Scan a local sample:

```bash
python -m apps.cli.main scan ./sample_repos/vulnerable_node_project
```

Scan a public GitHub repository:

```bash
python -m apps.cli.main scan https://github.com/example/repository
```

The CLI writes:

```text
outputs/reports/report.json
outputs/reports/report.md
outputs/sbom/sbom.json
```

OSV requests use `https://api.osv.dev/v1/query`. An unavailable API does not
stop the scan; the report contains a warning instead.

## Risk Scoring

Weights are stored in `config/risk_score.yaml`. The levels are:

| Score | Level |
|---:|---|
| 0-30 | LOW |
| 31-60 | MEDIUM |
| 61-80 | HIGH |
| 81+ | CRITICAL |

## Tests

```bash
pytest
```

The sample repositories contain intentionally insecure, fake-only values for
testing. Do not place real credentials in samples or reports.

