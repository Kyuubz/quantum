from __future__ import annotations

from pathlib import Path

from scripts.run_benchmarks import run_suite


def test_benchmark_suite_smoke_outputs_json_csv_and_charts(tmp_path: Path) -> None:
    report = run_suite(iterations=5, warmup=1, out_dir=tmp_path)
    assert "hardware" in report
    assert len(report["results"]) == 5
    assert (tmp_path / "results.json").exists()
    assert (tmp_path / "results.csv").exists()
    assert (tmp_path / "latency_comparison.png").stat().st_size > 1000
    assert (tmp_path / "size_comparison.png").stat().st_size > 1000