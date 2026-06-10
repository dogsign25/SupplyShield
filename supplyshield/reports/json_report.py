from __future__ import annotations

import json
from pathlib import Path

from supplyshield.core.result import ScanResult


def write_json_report(result: ScanResult, output_path: Path) -> None:
    output_path.write_text(
        json.dumps(
            result.model_dump(mode="json"),
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

