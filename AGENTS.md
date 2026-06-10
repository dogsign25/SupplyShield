# AGENTS.md

## Project
SupplyShield is a defensive S/W supply chain security scanner.

## Rules
- Build defensive security tooling only.
- Do not implement exploit code, credential abuse, malware, persistence, or exfiltration.
- Never print full secrets. Always mask detected secrets.
- Do not send detected secrets to external APIs.
- Keep code modular and testable.
- Use Python 3.11+, type hints, pydantic, Typer, requests, rich, pytest.
- Primary MVP target is CLI scanning.
- Generate JSON report, Markdown report, and SBOM JSON.

## Scan Scope
Analyze:
- package.json
- requirements.txt
- .env and source files for secrets
- Dockerfile
- vulnerable dependencies using OSV API

## Output
Write results to:
- outputs/reports/report.json
- outputs/reports/report.md
- outputs/sbom/sbom.json