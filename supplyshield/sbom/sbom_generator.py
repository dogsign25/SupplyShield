from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

from supplyshield.analyzers.dependency.dependency_model import Dependency
from supplyshield.sbom.sbom_model import Sbom, SbomComponent, SbomMetadata


def _purl(dependency: Dependency) -> str:
    ecosystem = "pypi" if dependency.ecosystem == "PyPI" else "npm"
    name = quote(dependency.name, safe="@/")
    suffix = f"@{quote(dependency.version, safe='.-_')}" if dependency.version else ""
    return f"pkg:{ecosystem}/{name}{suffix}"


class SbomGenerator:
    def generate(self, dependencies: list[Dependency]) -> Sbom:
        unique: dict[tuple[str, str, str], Dependency] = {
            (item.ecosystem, item.name, item.version): item
            for item in dependencies
        }
        components = [
            SbomComponent(
                name=item.name,
                version=item.version,
                ecosystem=item.ecosystem,
                purl=_purl(item),
            )
            for item in sorted(
                unique.values(),
                key=lambda value: (value.ecosystem, value.name, value.version),
            )
        ]
        return Sbom(
            metadata=SbomMetadata(component_count=len(components)),
            components=components,
        )

    def write(self, dependencies: list[Dependency], output_path: Path) -> Sbom:
        sbom = self.generate(dependencies)
        output_path.write_text(
            json.dumps(
                sbom.model_dump(by_alias=True),
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        return sbom

