from __future__ import annotations

import json
import re
from pathlib import Path

from supplyshield.analyzers.dependency.dependency_model import Dependency


def normalize_npm_version(version: str) -> str:
    value = version.strip()
    value = re.sub(r"^[\^~<>=\s]+", "", value)
    match = re.search(r"\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.-]+)?", value)
    return match.group(0) if match else value


class PackageJsonAnalyzer:
    def analyze(self, path: Path) -> list[Dependency]:
        data = json.loads(path.read_text(encoding="utf-8"))
        findings: list[Dependency] = []
        for section in ("dependencies", "devDependencies"):
            dependencies = data.get(section, {})
            if not isinstance(dependencies, dict):
                continue
            for name, version in dependencies.items():
                if not isinstance(name, str) or not isinstance(version, str):
                    continue
                findings.append(
                    Dependency(
                        name=name,
                        version=normalize_npm_version(version),
                        ecosystem="npm",
                        source_file=path.name,
                    )
                )
        return findings


def analyze_package_json(path: Path) -> list[Dependency]:
    return PackageJsonAnalyzer().analyze(path)

