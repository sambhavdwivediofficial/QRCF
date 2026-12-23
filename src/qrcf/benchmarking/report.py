from __future__ import annotations


def format_report(results: list) -> str:
    header = (
        f"{'Operation':<40}{'Iterations':>12}{'Mean (ms)':>14}"
        f"{'Min (ms)':>12}{'Max (ms)':>12}{'Ops/sec':>14}"
    )
    lines = [header, "-" * len(header)]
    for result in results:
        lines.append(
            f"{result.operation:<40}"
            f"{result.iterations:>12}"
            f"{result.mean_seconds * 1000:>14.4f}"
            f"{result.min_seconds * 1000:>12.4f}"
            f"{result.max_seconds * 1000:>12.4f}"
            f"{result.operations_per_second:>14.1f}"
        )
    return "\n".join(lines)
