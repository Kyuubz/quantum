from __future__ import annotations

import argparse
import csv
import json
import math
import os
import platform
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import matplotlib
import oqs

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from tabulate import tabulate  # noqa: E402

from src.crypto.signers import (  # noqa: E402
    AlgId,
    ECDSASigner,
    HybridSigner,
    MLDSA65Signer,
    MLDSASigner,
    Signer,
)

BENCHMARK_ALGS: tuple[AlgId, ...] = (
    "ECDSA-P256",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "HYBRID-ECDSA-P256-ML-DSA-65",
)


@dataclass(frozen=True)
class LatencyPercentiles:
    p50_ms: float
    p95_ms: float
    p99_ms: float
    mean_ms: float


@dataclass(frozen=True)
class AlgorithmBenchmarkResult:
    alg_id: AlgId
    public_key_bytes: int
    secret_key_bytes: int
    signature_bytes: int
    serialized_tx_bytes: int
    keygen: LatencyPercentiles
    sign: LatencyPercentiles
    verify: LatencyPercentiles


def compute_percentiles(samples_ms: list[float]) -> LatencyPercentiles:
    if not samples_ms:
        raise ValueError("Cannot compute percentiles of empty sample list")
    ordered = sorted(samples_ms)
    n = len(ordered)

    def pct(q: float) -> float:
        idx = min(n - 1, max(0, math.ceil((q / 100.0) * n) - 1))
        return round(ordered[idx], 4)

    return LatencyPercentiles(
        p50_ms=pct(50.0),
        p95_ms=pct(95.0),
        p99_ms=pct(99.0),
        mean_ms=round(sum(ordered) / n, 4),
    )


def collect_hardware_spec() -> dict[str, Any]:
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "os": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor() or "unknown",
        "cpu_count": os.cpu_count() or 1,
        "python_version": platform.python_version(),
        "liboqs_version": getattr(oqs, "oqs_version", lambda: "unknown")(),
    }


def _build_signer(alg_id: AlgId) -> Signer:
    if alg_id == "ECDSA-P256":
        return ECDSASigner()
    if alg_id == "ML-DSA-44":
        return MLDSASigner("ML-DSA-44")
    if alg_id == "ML-DSA-65":
        return MLDSA65Signer()
    if alg_id == "ML-DSA-87":
        return MLDSASigner("ML-DSA-87")
    if alg_id == "HYBRID-ECDSA-P256-ML-DSA-65":
        return HybridSigner()
    raise ValueError(f"Unsupported algorithm: {alg_id}")


def benchmark_algorithm(
    alg_id: AlgId,
    iterations: int = 100,
    warmup: int = 10,
) -> AlgorithmBenchmarkResult:
    payload = b'{"sender":"alice","recipient":"treasury","amount":125.5}'

    for _ in range(warmup):
        warm_signer = _build_signer(alg_id)
        warm_env = warm_signer.sign(payload)
        warm_signer.verify(payload, warm_env)

    keygen_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        _build_signer(alg_id)
        keygen_ms.append((time.perf_counter_ns() - t0) / 1e6)

    signer = _build_signer(alg_id)
    sign_ms: list[float] = []
    last_env = signer.sign(payload)
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        last_env = signer.sign(payload)
        sign_ms.append((time.perf_counter_ns() - t0) / 1e6)

    verify_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        ok = signer.verify(payload, last_env)
        verify_ms.append((time.perf_counter_ns() - t0) / 1e6)
        if not ok:
            raise RuntimeError(f"Verification failed during benchmark for {alg_id}")

    import base64

    raw_sig = base64.b64decode(last_env.signature_b64)
    sample_tx_json = json.dumps(
        {
            "sender_pk_b64": base64.b64encode(signer.public_key).decode("ascii"),
            "recipient": "treasury",
            "amount": 125.5,
            "envelope": last_env.to_dict(),
        },
        separators=(",", ":"),
    ).encode("utf-8")

    return AlgorithmBenchmarkResult(
        alg_id=alg_id,
        public_key_bytes=len(signer.public_key),
        secret_key_bytes=len(signer.secret_key),
        signature_bytes=len(raw_sig),
        serialized_tx_bytes=len(sample_tx_json),
        keygen=compute_percentiles(keygen_ms),
        sign=compute_percentiles(sign_ms),
        verify=compute_percentiles(verify_ms),
    )


def generate_charts(results: list[AlgorithmBenchmarkResult], out_dir: Path) -> None:
    labels = [r.alg_id.replace("HYBRID-ECDSA-P256-ML-DSA-65", "HYBRID-P256+65") for r in results]
    x = list(range(len(labels)))
    width = 0.26

    fig, ax = plt.subplots(figsize=(10, 5.2))
    ax.bar([i - width for i in x], [r.keygen.p50_ms for r in results], width, label="KeyGen p50")
    ax.bar(x, [r.sign.p50_ms for r in results], width, label="Sign p50")
    ax.bar([i + width for i in x], [r.verify.p50_ms for r in results], width, label="Verify p50")
    ax.set_ylabel("Latency (ms)")
    ax.set_title("Crypto-Agile Signing Latency (p50 ms) — OpenSSL P-256 vs FIPS 204 ML-DSA")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=12, ha="right")
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_dir / "latency_comparison.png", dpi=180)
    plt.close(fig)

    fig2, ax2 = plt.subplots(figsize=(10, 5.2))
    ax2.bar(
        [i - width for i in x], [r.public_key_bytes for r in results], width, label="Public Key"
    )
    ax2.bar(x, [r.signature_bytes for r in results], width, label="Signature")
    ax2.bar(
        [i + width for i in x], [r.serialized_tx_bytes for r in results], width, label="Signed Tx"
    )
    ax2.set_ylabel("Size (Bytes)")
    ax2.set_title("Wire & Storage Footprint (Bytes) — Keys, Signatures & Signed Transactions")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, rotation=12, ha="right")
    ax2.legend()
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    fig2.tight_layout()
    fig2.savefig(out_dir / "size_comparison.png", dpi=180)
    plt.close(fig2)


def run_suite(
    iterations: int = 100,
    warmup: int = 10,
    out_dir: Path = Path("benchmarks"),
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    hw = collect_hardware_spec()
    results = [
        benchmark_algorithm(alg_id, iterations=iterations, warmup=warmup)
        for alg_id in BENCHMARK_ALGS
    ]

    report: dict[str, Any] = {
        "hardware": hw,
        "parameters": {"iterations": iterations, "warmup": warmup},
        "results": [asdict(r) for r in results],
    }

    (out_dir / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    with (out_dir / "results.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "alg_id",
                "pk_bytes",
                "sk_bytes",
                "sig_bytes",
                "tx_bytes",
                "keygen_p50_ms",
                "keygen_p95_ms",
                "keygen_p99_ms",
                "sign_p50_ms",
                "sign_p95_ms",
                "sign_p99_ms",
                "verify_p50_ms",
                "verify_p95_ms",
                "verify_p99_ms",
            ]
        )
        for r in results:
            writer.writerow(
                [
                    r.alg_id,
                    r.public_key_bytes,
                    r.secret_key_bytes,
                    r.signature_bytes,
                    r.serialized_tx_bytes,
                    r.keygen.p50_ms,
                    r.keygen.p95_ms,
                    r.keygen.p99_ms,
                    r.sign.p50_ms,
                    r.sign.p95_ms,
                    r.sign.p99_ms,
                    r.verify.p50_ms,
                    r.verify.p95_ms,
                    r.verify.p99_ms,
                ]
            )

    generate_charts(results, out_dir)

    table_rows = [
        [
            r.alg_id,
            r.public_key_bytes,
            r.signature_bytes,
            r.serialized_tx_bytes,
            f"{r.keygen.p50_ms:.3f} / {r.keygen.p95_ms:.3f}",
            f"{r.sign.p50_ms:.3f} / {r.sign.p95_ms:.3f}",
            f"{r.verify.p50_ms:.3f} / {r.verify.p95_ms:.3f}",
        ]
        for r in results
    ]
    print(
        tabulate(
            table_rows,
            headers=[
                "Algorithm",
                "PK (B)",
                "Sig (B)",
                "Tx (B)",
                "KeyGen p50/p95 (ms)",
                "Sign p50/p95 (ms)",
                "Verify p50/p95 (ms)",
            ],
            tablefmt="github",
        )
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run reproducible crypto-agile benchmarks.")
    parser.add_argument("--iterations", type=int, default=100, help="Measured runs per operation")
    parser.add_argument("--warmup", type=int, default=10, help="Warm-up runs per operation")
    parser.add_argument("--out-dir", type=Path, default=Path("benchmarks"), help="Output directory")
    args = parser.parse_args()
    run_suite(iterations=args.iterations, warmup=args.warmup, out_dir=args.out_dir)


if __name__ == "__main__":
    main()