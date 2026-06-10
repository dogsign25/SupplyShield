from __future__ import annotations

import re
from pathlib import Path

from supplyshield.analyzers.docker.docker_model import DockerFinding
from supplyshield.analyzers.docker.dockerfile_parser import parse_dockerfile

SECRET_ENV_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|password|token|credential)\b"
)


class DockerSecurityChecker:
    def analyze(self, path: Path, root: Path | None = None) -> list[DockerFinding]:
        instructions = parse_dockerfile(path)
        file_path = str(path.relative_to(root)) if root else path.name
        findings: list[DockerFinding] = []

        def add(rule_id: str, message: str, severity: str, line: int) -> None:
            findings.append(
                DockerFinding(
                    rule_id=rule_id,
                    message=message,
                    severity=severity,
                    file_path=file_path,
                    line_number=line,
                )
            )

        for instruction in instructions:
            if instruction.keyword == "FROM":
                image = instruction.value.split()[0]
                if ":" not in image or image.endswith(":latest"):
                    add(
                        "DOCKER_LATEST_TAG",
                        "Base image uses an implicit or explicit latest tag.",
                        "MEDIUM",
                        instruction.line_number,
                    )
            elif instruction.keyword == "USER" and instruction.value.lower() in {
                "root",
                "0",
                "0:0",
            }:
                add(
                    "DOCKER_ROOT_USER",
                    "Container explicitly runs as root.",
                    "HIGH",
                    instruction.line_number,
                )
            elif instruction.keyword == "ENV" and SECRET_ENV_RE.search(
                instruction.value
            ):
                add(
                    "DOCKER_SECRET_ENV",
                    "ENV instruction appears to contain secret material.",
                    "HIGH",
                    instruction.line_number,
                )
            elif instruction.keyword == "ADD":
                add(
                    "DOCKER_ADD_USAGE",
                    "Use COPY instead of ADD unless archive extraction is required.",
                    "LOW",
                    instruction.line_number,
                )

        keywords = {item.keyword for item in instructions}
        if "USER" not in keywords:
            add(
                "DOCKER_MISSING_USER",
                "No USER instruction; the container may run as root.",
                "HIGH",
                0,
            )
        if "HEALTHCHECK" not in keywords:
            add(
                "DOCKER_MISSING_HEALTHCHECK",
                "No HEALTHCHECK instruction is defined.",
                "MEDIUM",
                0,
            )
        return findings

