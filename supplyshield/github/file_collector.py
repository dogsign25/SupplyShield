from __future__ import annotations

import os
from pathlib import Path

EXCLUDED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "outputs",
}


def collect_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for current_root, directories, filenames in os.walk(root):
        directories[:] = sorted(
            name for name in directories if name not in EXCLUDED_DIRECTORIES
        )
        current_path = Path(current_root)
        files.extend(current_path / name for name in sorted(filenames))
    return files

