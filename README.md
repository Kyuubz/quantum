# Crypto-Agile Post-Quantum Ledger & Signature Benchmark (ML-DSA / Dilithium3 vs. ECDSA)

A Python cryptographic ledger and benchmarking harness evaluating **NIST Post-Quantum Cryptography (Dilithium3 via liboqs)** against classical **ECDSA (NIST256p)** for transaction authentication, latency overhead, and simulated quantum signature-forgery resilience.

## Architecture & Capabilities
- **Crypto-Agile Signing & Verification (blockchain.py):** Supports runtime switching between Dilithium3 (3,293-byte signatures) and classical ECDSA (NIST256p) over SHA3-512 canonical transaction digests, encoded with Base85 to reduce payload bloat compared to Base64/Hex.
- **Quantum Threat Simulation (--ecdsa --quantum-attack):** Demonstrates Shor's algorithm signature-forgery risk on classical ECDSA endpoints versus lattice-based signature rejection under Dilithium3.
- **Microsecond Telemetry & Standalone Benchmark (benchmark.py):** Captures perf_counter_ns key generation, signing, and verification distributions across repeated runs, exporting structured JSON and tabular summaries.

## Architecture Decision Records (ADRs)
- **ADR-001 — Dilithium3 (NIST Level 3) via liboqs over Classical ECDSA:** Selected lattice-based Dilithium3 to mitigate store-now-decrypt-later and future Shor's algorithm key-recovery threats while benchmarking real-world verification latency costs.
- **ADR-002 — Base85 Encoding for Post-Quantum Public Keys & Signatures:** Because Dilithium3 signatures are 3,293 bytes (vs. 64 bytes for ECDSA), Base85 reduces JSON transport expansion from ~33% (Base64) to ~25%.
- **ADR-003 — SHA3-512 Canonical Transaction Hashing:** Standardized on SHA3-512 over sorted, whitespace-stripped JSON payloads to guarantee deterministic cross-node digests and higher pre-image security margins.

## Project Structure
- blockchain.py — Flask node, crypto-agile transaction validator & nanosecond profiler
- benchmark.py — Standalone KeyGen / Sign / Verify benchmark harness (Dilithium3 vs ECDSA)
- tests/test_attack.py — End-to-end signature validation, bit-flip sensitivity & forgery tests

## Quickstart
Run standalone benchmark: python benchmark.py (or --ecdsa)
Start node & run security suite: python blockchain.py -p 5000 && python tests/test_attack.py
