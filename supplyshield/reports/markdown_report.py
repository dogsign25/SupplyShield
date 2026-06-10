from __future__ import annotations

from pathlib import Path

from supplyshield.core.result import ScanResult


def _cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def write_markdown_report(result: ScanResult, output_path: Path) -> None:
    risk = result.risk
    lines = [
        "# SupplyShield Risk Report",
        "",
        "## Target",
        f"- Repository / Path: {_cell(result.target)}",
        f"- Scan Time: {result.scan_time.isoformat()}",
        "",
        "## Risk Summary",
        f"- Risk Score: {risk.score if risk else 'N/A'}",
        f"- Risk Level: {risk.level if risk else 'N/A'}",
        f"- Lockfile Found: {'Yes' if result.lockfile_found else 'No'}",
        "",
        "## Dependency Summary",
        "| Ecosystem | Name | Version | Source File |",
        "|---|---|---|---|",
    ]
    lines.extend(
        f"| {_cell(item.ecosystem)} | {_cell(item.name)} | "
        f"{_cell(item.version or 'unpinned')} | {_cell(item.source_file)} |"
        for item in result.dependencies
    )
    lines.extend(
        [
            "",
            "## Vulnerability Findings",
            "| Severity | Package | Version | Vulnerability ID | Summary |",
            "|---|---|---|---|---|",
        ]
    )
    lines.extend(
        f"| {_cell(item.severity)} | {_cell(item.package_name)} | "
        f"{_cell(item.version)} | {_cell(item.vulnerability_id)} | "
        f"{_cell(item.summary)} |"
        for item in result.vulnerabilities
    )
    lines.extend(
        [
            "",
            "## Secret Findings",
            "| Severity | Type | File | Line | Masked Value |",
            "|---|---|---|---|---|",
        ]
    )
    lines.extend(
        f"| {_cell(item.severity)} | {_cell(item.type)} | "
        f"{_cell(item.file_path)} | {item.line_number} | "
        f"`{_cell(item.masked_value)}` |"
        for item in result.secrets
    )
    lines.extend(
        [
            "",
            "## Dockerfile Findings",
            "| Severity | Rule ID | File | Line | Message |",
            "|---|---|---|---|---|",
        ]
    )
    lines.extend(
        f"| {_cell(item.severity)} | {_cell(item.rule_id)} | "
        f"{_cell(item.file_path)} | {item.line_number or '-'} | "
        f"{_cell(item.message)} |"
        for item in result.docker_findings
    )
    lines.extend(["", "## Warnings"])
    lines.extend(f"- {_cell(warning)}" for warning in result.warnings)
    if not result.warnings:
        lines.append("- None")
    lines.extend(["", "## SBOM", f"- SBOM file path: {result.sbom_path}", ""])
    output_path.write_text("\n".join(lines), encoding="utf-8")

