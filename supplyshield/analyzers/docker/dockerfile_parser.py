from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DockerInstruction:
    keyword: str
    value: str
    line_number: int


def parse_dockerfile(path: Path) -> list[DockerInstruction]:
    instructions: list[DockerInstruction] = []
    for number, raw_line in enumerate(
        path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        keyword, _, value = line.partition(" ")
        instructions.append(
            DockerInstruction(keyword.upper(), value.strip(), number)
        )
    return instructions

