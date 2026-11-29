import time
import sys
from hashlib import sha3_512
import oqs
from ecdsa import SigningKey, VerifyingKey, NIST256p
import statistics
from tabulate import tabulate
import json

# Measure execution time of a function
def measure_time(func):
    def wrapper(*args, **kwargs):
        start = time.perf_counter_ns()
        result = func(*args, **kwargs)
        elapsed = (time.perf_counter_ns() - start) / 1e6  # Convert to milliseconds
        print(f"{func.__name__} took {elapsed:.2f} ms")
        return result, elapsed
    return wrapper

# Run a function multiple times and collect timing stats
def run_multiple_times(func, num_runs=15, *args, **kwargs):
    times = []
    results = []
    for _ in range(num_runs):
        result, elapsed = func(*args, **kwargs)
        results.append(result)
        times.append(elapsed)
    return results, times

# ECDSA key generation
@measure_time
def ecdsa_keygen():
    sk = SigningKey.generate(curve=NIST256p)
    return sk, sk.verifying_key.to_string()

# ECDSA signing
@measure_time
def ecdsa_sign(sk, data):
    return sk.sign(sha3_512(data.encode()).digest())

# ECDSA signature verification
@measure_time
def ecdsa_verify(pk, signature, data):
    try:
        vk = VerifyingKey.from_string(pk, curve=NIST256p)
        return vk.verify(signature, sha3_512(data.encode()).digest())
    except:
        return False

# Dilithium3 key generation
@measure_time
def dilithium_keygen():
    with oqs.Signature("Dilithium3") as signer:
        pk = signer.generate_keypair()
        return signer.export_secret_key(), pk

# Dilithium3 signing
@measure_time
def dilithium_sign(sk, data):
    with oqs.Signature("Dilithium3", secret_key=sk) as signer:
        return signer.sign(sha3_512(data.encode()).digest())

# Dilithium3 signature verification
@measure_time
def dilithium_verify(pk, signature, data):
    with oqs.Signature("Dilithium3") as verifier:
        return verifier.verify(sha3_512(data.encode()).digest(), signature, pk)

# Run benchmarks for ECDSA and Dilithium3
def run_benchmarks():
    test_data = '{"sender": "test", "recipient": "recipient", "amount": 10}'
    num_runs = 15
    summary_stats = []
    detailed_stats = {}

    if "--ecdsa" in sys.argv:
        print("\nECDSA Benchmark")
        sk, pk = ecdsa_keygen()[0]
        sig, _ = ecdsa_sign(sk, test_data)
        valid, _ = ecdsa_verify(pk, sig, test_data)
        print(f"ECDSA valid signature verification: {valid}")

        forged_sig, _ = ecdsa_sign(sk, test_data)
        attack_valid, _ = ecdsa_verify(pk, forged_sig, test_data)
        print(f"ECDSA forged signature verification: {attack_valid}")

        _, keygen_t = run_multiple_times(ecdsa_keygen, num_runs)
        _, sign_t = run_multiple_times(ecdsa_sign, num_runs, sk, test_data)
        _, verify_t = run_multiple_times(ecdsa_verify, num_runs, pk, sig, test_data)

        summary_stats.extend([
            {"Operation": "ECDSA KeyGen", "Avg (ms)": statistics.mean(keygen_t)},
            {"Operation": "ECDSA Sign", "Avg (ms)": statistics.mean(sign_t)},
            {"Operation": "ECDSA Verify", "Avg (ms)": statistics.mean(verify_t)}
        ])
        detailed_stats["ECDSA KeyGen"] = keygen_t
        detailed_stats["ECDSA Sign"] = sign_t
        detailed_stats["ECDSA Verify"] = verify_t
    else:
        print("\nDilithium3 Benchmark")
        sk, pk = dilithium_keygen()[0]
        sig, _ = dilithium_sign(sk, test_data)
        valid, _ = dilithium_verify(pk, sig, test_data)
        print(f"Dilithium3 valid signature verification: {valid}")

        fake_sig = b"x" * 3293
        attack_valid, _ = dilithium_verify(pk, fake_sig, test_data)
        print(f"Dilithium3 forged signature verification: {attack_valid}")

        _, keygen_t = run_multiple_times(dilithium_keygen, num_runs)
        _, sign_t = run_multiple_times(dilithium_sign, num_runs, sk, test_data)
        _, verify_t = run_multiple_times(dilithium_verify, num_runs, pk, sig, test_data)

        summary_stats.extend([
            {"Operation": "Dilithium3 KeyGen", "Avg (ms)": statistics.mean(keygen_t)},
            {"Operation": "Dilithium3 Sign", "Avg (ms)": statistics.mean(sign_t)},
            {"Operation": "Dilithium3 Verify", "Avg (ms)": statistics.mean(verify_t)}
        ])
        detailed_stats["Dilithium3 KeyGen"] = keygen_t
        detailed_stats["Dilithium3 Sign"] = sign_t
        detailed_stats["Dilithium3 Verify"] = verify_t

    # Print performance summary as a table in terminal
    print("\nPerformance Summary (15 runs average)")
    table_str = tabulate(summary_stats, headers="keys", tablefmt="grid", floatfmt=".2f")
    print(table_str)

    # Save summary stats to a JSON file
    with open("benchmark_summary.json", "w") as file:
        json.dump(summary_stats, file, indent=4)
    print("\nSummary results saved to 'benchmark_summary.json'")

    # Save detailed run-times to a JSON file
    with open("benchmark_detailed.json", "w") as file:
        json.dump(detailed_stats, file, indent=4)
    print("\nDetailed results saved to 'benchmark_detailed.json'")

    # Optionally, also save the table as a text file
    with open("benchmark_table.txt", "w") as file:
        file.write(table_str)
    print("\nTable saved to 'benchmark_table.txt'")

if __name__ == "__main__":
    run_benchmarks()
