.PHONY: setup test bench lint fmt

setup:
    pip install -e ".[dev]"
    cd rust && cargo build

test:
    pytest
    cd rust && cargo test --workspace

bench:
    python benchmarks/run_benchmarks.py
    cd rust && cargo bench --workspace

lint:
    ruff check src tests
    cd rust && cargo clippy --workspace --all-targets

fmt:
    ruff format src tests
    cd rust && cargo fmt --all
