from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def is_high_entropy(value: str) -> bool:
    candidate = value.strip("'\"`")
    if len(candidate) < 20 or candidate.isdigit():
        return False
    return shannon_entropy(candidate) >= 4.0

