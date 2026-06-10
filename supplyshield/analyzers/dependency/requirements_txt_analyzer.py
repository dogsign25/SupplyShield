from __future__ import annotations

import re
from pathlib import Path

from supplyshield.analyzers.dependency.dependency_model import Dependency

REQUIREMENT_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*"
    r"(?:(?:===|==|~=|>=|<=|>|<)\s*([^,;\s]+))?"
)


class RequirementsTxtAnalyzer:
    def analyze(self, path: Path) -> list[Dependency]:
        dependencies: list[Dependency] = []
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "http://", "https://", "git+")):
                continue
            match = REQUIREMENT_RE.match(line)
            if not match:
                continue
            name, version = match.groups()
            dependencies.append(
                Dependency(
                    name=name,
                    version=version or "",
                    ecosystem="PyPI",
                    source_file=path.name,
                )
            )
        return dependencies


def analyze_requirements_txt(path: Path) -> list[Dependency]:
    return RequirementsTxtAnalyzer().analyze(path)

