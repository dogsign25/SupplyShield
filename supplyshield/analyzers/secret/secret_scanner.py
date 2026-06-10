from __future__ import annotations

import re
from pathlib import Path

from supplyshield.analyzers.secret.entropy_detector import is_high_entropy
from supplyshield.analyzers.secret.regex_detector import detect_patterns
from supplyshield.analyzers.secret.secret_model import SecretFinding

SCANNABLE_SUFFIXES = {
    ".env",
    ".js",
    ".ts",
    ".py",
    ".json",
    ".yaml",
    ".yml",
    ".txt",
}
TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9_./+-]{20,}={0,2}")


def mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    visible = 4
    return f"{value[:visible]}{'*' * max(4, len(value) - 8)}{value[-visible:]}"


class SecretScanner:
    def scan_file(self, path: Path, root: Path | None = None) -> list[SecretFinding]:
        findings: list[SecretFinding] = []
        display_path = str(path.relative_to(root)) if root else str(path)
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return findings

        for line_number, line in enumerate(lines, start=1):
            covered_spans: list[tuple[int, int]] = []
            seen: set[tuple[str, str]] = set()
            for finding_type, severity, value, span in detect_patterns(line):
                key = (finding_type, value)
                if key in seen:
                    continue
                seen.add(key)
                covered_spans.append(span)
                findings.append(
                    SecretFinding(
                        type=finding_type,
                        file_path=display_path,
                        line_number=line_number,
                        severity=severity,
                        masked_value=mask_secret(value),
                    )
                )

            for match in TOKEN_RE.finditer(line):
                value = match.group(0)
                if any(
                    start <= match.start() and match.end() <= end
                    for start, end in covered_spans
                ):
                    continue
                if not is_high_entropy(value):
                    continue
                findings.append(
                    SecretFinding(
                        type="HIGH_ENTROPY_STRING",
                        file_path=display_path,
                        line_number=line_number,
                        severity="MEDIUM",
                        masked_value=mask_secret(value),
                    )
                )
        return findings

    def scan(self, root: Path) -> list[SecretFinding]:
        findings: list[SecretFinding] = []
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if path.name == "Dockerfile" or path.suffix.lower() in SCANNABLE_SUFFIXES:
                findings.extend(self.scan_file(path, root))
        return findings
