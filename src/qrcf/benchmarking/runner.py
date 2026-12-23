from __future__ import annotations

import time

from qrcf.benchmarking.metrics import BenchmarkResult


def time_operation(operation: str, func, iterations: int = 100) -> BenchmarkResult:
    durations = []
    for _ in range(iterations):
        start = time.perf_counter()
        func()
        end = time.perf_counter()
        durations.append(end - start)
    total = sum(durations)
    return BenchmarkResult(
        operation=operation,
        iterations=iterations,
        total_seconds=total,
        mean_seconds=total / iterations,
        min_seconds=min(durations),
        max_seconds=max(durations),
    )
