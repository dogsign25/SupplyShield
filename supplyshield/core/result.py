from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from supplyshield.analyzers.dependency.dependency_model import Dependency
from supplyshield.analyzers.docker.docker_model import DockerFinding
from supplyshield.analyzers.secret.secret_model import SecretFinding
from supplyshield.analyzers.vulnerability.vuln_model import VulnerabilityFinding


class RiskResult(BaseModel):
    score: int
    level: str


class ScanResult(BaseModel):
    target: str
    scanned_path: str
    scan_time: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    dependencies: list[Dependency] = Field(default_factory=list)
    vulnerabilities: list[VulnerabilityFinding] = Field(default_factory=list)
    secrets: list[SecretFinding] = Field(default_factory=list)
    docker_findings: list[DockerFinding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    lockfile_found: bool = False
    risk: RiskResult | None = None
    sbom_path: str = "outputs/sbom/sbom.json"

