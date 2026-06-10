from __future__ import annotations

from pathlib import Path

import yaml

from supplyshield.core.result import RiskResult, ScanResult

DEFAULT_WEIGHTS = {
    "vulnerability": {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 5},
    "secret": {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 5},
    "docker": {"CRITICAL": 20, "HIGH": 15, "MEDIUM": 10, "LOW": 5},
    "no_lockfile": 10,
}


class RiskEngine:
    def __init__(self, config_path: Path | None = None) -> None:
        self.weights = DEFAULT_WEIGHTS
        if config_path and config_path.exists():
            loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                self.weights = loaded

    def calculate(self, result: ScanResult) -> RiskResult:
        score = 0
        for vulnerability in result.vulnerabilities:
            score += self.weights["vulnerability"].get(
                vulnerability.severity.upper(), 0
            )
        for secret in result.secrets:
            score += self.weights["secret"].get(secret.severity.upper(), 0)
        for finding in result.docker_findings:
            score += self.weights["docker"].get(finding.severity.upper(), 0)
        if not result.lockfile_found:
            score += int(self.weights["no_lockfile"])

        if score <= 30:
            level = "LOW"
        elif score <= 60:
            level = "MEDIUM"
        elif score <= 80:
            level = "HIGH"
        else:
            level = "CRITICAL"
        return RiskResult(score=score, level=level)

