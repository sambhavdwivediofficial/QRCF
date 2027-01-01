import time

from qrcf.benchmarking.metrics import BenchmarkResult
from qrcf.benchmarking.report import format_report
from qrcf.benchmarking.runner import time_operation


def test_time_operation_reports_correct_iteration_count():
    result = time_operation("noop", lambda: None, iterations=10)
    assert result.iterations == 10


def test_time_operation_measures_positive_durations():
    result = time_operation("sleep", lambda: time.sleep(0.001), iterations=5)
    assert result.mean_seconds > 0
    assert result.min_seconds > 0
    assert result.max_seconds >= result.min_seconds
    assert result.total_seconds >= result.mean_seconds * 5


def test_operations_per_second_is_inverse_of_mean():
    result = BenchmarkResult(
        operation="x",
        iterations=1,
        total_seconds=0.5,
        mean_seconds=0.5,
        min_seconds=0.5,
        max_seconds=0.5,
    )
    assert abs(result.operations_per_second - 2.0) < 1e-9


def test_operations_per_second_handles_zero_mean():
    result = BenchmarkResult(
        operation="x",
        iterations=1,
        total_seconds=0.0,
        mean_seconds=0.0,
        min_seconds=0.0,
        max_seconds=0.0,
    )
    assert result.operations_per_second == float("inf")


def test_format_report_includes_operation_names():
    results = [time_operation("op-one", lambda: None, iterations=3)]
    report = format_report(results)
    assert "op-one" in report
    assert "Operation" in report
