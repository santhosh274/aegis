"""Concurrent multi-host orchestration, scope-gated per target.

Each (target, probe) job runs through the same single-host pipeline;
a failure on one host never cancels the others. Concurrency is bounded
by max_workers (the planner threshold for parallel assessments).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable

from core.knowledge_base.models import Finding


@dataclass
class HostResult:
    target: str
    probe: str
    finding: Finding | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.finding is not None


def run_multi_host(
    jobs: list[tuple[str, str]],
    runner: Callable[[str, str], Finding],
    max_workers: int = 4,
) -> list[HostResult]:
    if max_workers < 1:
        raise ValueError("max_workers must be >= 1")
    results: list[HostResult] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(runner, target, probe): (target, probe)
            for target, probe in jobs
        }
        for future in as_completed(futures):
            target, probe = futures[future]
            try:
                results.append(HostResult(target, probe, finding=future.result()))
            except Exception as exc:  # isolate per-host failure
                results.append(HostResult(target, probe, error=str(exc)))
    return sorted(results, key=lambda r: (r.target, r.probe))
