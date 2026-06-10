from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class PatternDefinition:
    finding_type: str
    severity: str
    pattern: re.Pattern[str]
    value_group: int = 0


PATTERNS = (
    PatternDefinition(
        "AWS_ACCESS_KEY",
        "CRITICAL",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    PatternDefinition(
        "GITHUB_TOKEN",
        "CRITICAL",
        re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    ),
    PatternDefinition(
        "JWT",
        "HIGH",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"
        ),
    ),
    PatternDefinition(
        "API_KEY",
        "HIGH",
        re.compile(
            r"(?i)\b(?:api[_-]?key|access[_-]?token)\b\s*[:=]\s*"
            r"['\"]?([A-Za-z0-9_./+=-]{12,})['\"]?",
        ),
        1,
    ),
    PatternDefinition(
        "SECRET_KEY",
        "HIGH",
        re.compile(
            r"(?i)\b(?:secret(?:[_-]?key)?|client[_-]?secret|password)\b"
            r"\s*[:=]\s*['\"]?([^\s'\",;]{8,})['\"]?",
        ),
        1,
    ),
)


def detect_patterns(line: str) -> list[tuple[str, str, str, tuple[int, int]]]:
    matches: list[tuple[str, str, str, tuple[int, int]]] = []
    for definition in PATTERNS:
        for match in definition.pattern.finditer(line):
            value = match.group(definition.value_group)
            span = match.span(definition.value_group)
            matches.append(
                (definition.finding_type, definition.severity, value, span)
            )
    return matches

