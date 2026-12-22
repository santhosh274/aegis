"""Bounded comparison of pre/post-remediation exposure snapshots."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Exposure:
    target: str
    service: str
    port: int
    fingerprint: str = ""


def detect_regressions(before: set[Exposure], after: set[Exposure]) -> list[Exposure]:
    """Returns new or materially changed exposures; does not scan by itself."""
    return sorted(after - before, key=lambda item: (item.target, item.port, item.service))


def detect_stable_regressions(
    before: set[Exposure],
    after_scans: list[set[Exposure]],
    required_consecutive: int = 2,
) -> list[Exposure]:
    """New exposures seen in at least `required_consecutive` consecutive
    post-remediation scans. Transient one-scan exposures are filtered out
    so a flapping port cannot produce a false regression verdict."""
    if required_consecutive < 1:
        raise ValueError("required_consecutive must be >= 1")
    if len(after_scans) < required_consecutive:
        return []
    stable: set[Exposure] | None = None
    for start in range(len(after_scans) - required_consecutive + 1):
        window = after_scans[start:start + required_consecutive]
        common = set.intersection(*window) if window else set()
        stable = common if stable is None else (stable | common)
    return detect_regressions(before, stable or set())
