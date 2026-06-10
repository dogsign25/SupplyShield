from __future__ import annotations

from pathlib import Path


def ensure_output_directories(base: Path) -> tuple[Path, Path]:
    report_directory = base / "outputs" / "reports"
    sbom_directory = base / "outputs" / "sbom"
    report_directory.mkdir(parents=True, exist_ok=True)
    sbom_directory.mkdir(parents=True, exist_ok=True)
    return report_directory, sbom_directory

