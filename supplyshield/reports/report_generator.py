from __future__ import annotations

from pathlib import Path

from supplyshield.core.result import ScanResult
from supplyshield.reports.json_report import write_json_report
from supplyshield.reports.markdown_report import write_markdown_report


class ReportGenerator:
    def write(
        self, result: ScanResult, json_path: Path, markdown_path: Path
    ) -> None:
        write_json_report(result, json_path)
        write_markdown_report(result, markdown_path)

