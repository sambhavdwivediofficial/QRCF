from __future__ import annotations

import statistics
import time

from qrcf.core.exceptions import InvalidParameterError


def measure_timing_variance(func, trials: int = 200) -> dict:
    if trials < 2:
        raise InvalidParameterError("trials must be at least 2")
    durations = []
    for _ in range(trials):
        start = time.perf_counter()
        func()
        end = time.perf_counter()
        durations.append(end - start)
    return {
        "mean_seconds": statistics.mean(durations),
        "stdev_seconds": statistics.stdev(durations),
        "min_seconds": min(durations),
        "max_seconds": max(durations),
        "coefficient_of_variation": statistics.stdev(durations)
        / statistics.mean(durations)
        if statistics.mean(durations) > 0
        else float("inf"),
    }
