from __future__ import annotations

from pathlib import Path

from supplyshield.analyzers.vulnerability.vuln_analyzer import (
    VulnerabilityAnalyzer,
)
from supplyshield.core.result import ScanResult
from supplyshield.core.risk_engine import RiskEngine
from supplyshield.core.scanner import ProjectScanner
from supplyshield.reports.report_generator import ReportGenerator
from supplyshield.sbom.sbom_generator import SbomGenerator
from supplyshield.utils.file_utils import ensure_output_directories


class ScanPipeline:
    def __init__(
        self,
        vulnerability_analyzer: VulnerabilityAnalyzer | None = None,
    ) -> None:
        self.vulnerability_analyzer = (
            vulnerability_analyzer or VulnerabilityAnalyzer()
        )

    def run(
        self,
        target: str,
        scan_path: Path,
        output_base: Path | None = None,
    ) -> ScanResult:
        output_base = (output_base or Path.cwd()).resolve()
        report_directory, sbom_directory = ensure_output_directories(output_base)
        scanner = ProjectScanner()
        (
            dependencies,
            secrets,
            docker_findings,
            warnings,
            lockfile_found,
        ) = scanner.scan(scan_path)
        vulnerabilities, osv_warnings = self.vulnerability_analyzer.analyze(
            dependencies
        )
        warnings.extend(osv_warnings)

        sbom_path = sbom_directory / "sbom.json"
        SbomGenerator().write(dependencies, sbom_path)
        result = ScanResult(
            target=target,
            scanned_path=str(scan_path),
            dependencies=dependencies,
            vulnerabilities=vulnerabilities,
            secrets=secrets,
            docker_findings=docker_findings,
            warnings=warnings,
            lockfile_found=lockfile_found,
            sbom_path=str(sbom_path.relative_to(output_base)),
        )
        result.risk = RiskEngine(
            Path(__file__).parents[2] / "config" / "risk_score.yaml"
        ).calculate(result)
        ReportGenerator().write(
            result,
            report_directory / "report.json",
            report_directory / "report.md",
        )
        return result

