from __future__ import annotations

import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from urllib.parse import urlparse


def is_github_url(value: str) -> bool:
    parsed = urlparse(value)
    return (
        parsed.scheme in {"http", "https"}
        and parsed.hostname in {"github.com", "www.github.com"}
        and len([part for part in parsed.path.split("/") if part]) >= 2
    )


@contextmanager
def cloned_repository(url: str) -> Iterator[Path]:
    if not is_github_url(url):
        raise ValueError("Only public GitHub HTTP(S) repository URLs are supported.")
    with tempfile.TemporaryDirectory(prefix="supplyshield-") as temp_dir:
        destination = Path(temp_dir) / "repository"
        subprocess.run(
            ["git", "clone", "--depth", "1", "--", url, str(destination)],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        yield destination

