from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    operation: str
    iterations: int
    total_seconds: float
    mean_seconds: float
    min_seconds: float
    max_seconds: float

    @property
    def operations_per_second(self) -> float:
        if self.mean_seconds == 0:
            return float("inf")
        return 1.0 / self.mean_seconds
