from __future__ import annotations

import base64
import json
from dataclasses import replace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from src.crypto.signers import (
    ALGORITHM_SIZES,
    ECDSASigner,
    HybridSigner,
    MLDSA65Signer,
    MLDSASigner,
    Signer,
)


@pytest.fixture(scope="module")
def signers() -> dict[str, Signer]:
    return {
        "ECDSA-P256": ECDSASigner(),
        "ML-DSA-44": MLDSASigner("ML-DSA-44"),
        "ML-DSA-65": MLDSA65Signer(),
        "ML-DSA-87": MLDSASigner("ML-DSA-87"),
        "HYBRID-ECDSA-P256-ML-DSA-65": HybridSigner(),
    }


def test_fips204_mldsa65_exact_sizes(signers: dict[str, Signer]) -> None:
    mldsa65 = signers["ML-DSA-65"]
    assert len(mldsa65.public_key) == 1952
    assert len(mldsa65.secret_key) == 4032
    env = mldsa65.sign(b"test-payload")
    raw_sig = base64.b64decode(env.signature_b64)
    assert len(raw_sig) == 3309
    assert ALGORITHM_SIZES["ML-DSA-65"].signature_bytes == 3309


@settings(max_examples=20, deadline=None)
@given(
    payload=st.binary(min_size=1, max_size=512),
    context=st.text(
        alphabet=st.characters(min_codepoint=32, max_codepoint=126),
        min_size=1,
        max_size=64,
    ),
)
def test_hypothesis_valid_envelopes_verify_across_all_algorithms(
    signers: dict[str, Signer],
    payload: bytes,
    context: str,
) -> None:
    for signer in signers.values():
        env = signer.sign(payload, context=context)
        assert signer.verify(payload, env) is True


@settings(max_examples=20, deadline=None)
@given(
    payload=st.binary(min_size=1, max_size=256),
    bit_index=st.integers(min_value=0, max_value=500),
)
def test_hypothesis_single_bit_flip_in_signature_fails(
    signers: dict[str, Signer],
    payload: bytes,
    bit_index: int,
) -> None:
    for signer in signers.values():
        env = signer.sign(payload)
        raw_sig = bytearray(base64.b64decode(env.signature_b64))
        byte_pos = bit_index % len(raw_sig)
        bit_mask = 1 << (bit_index % 8)
        raw_sig[byte_pos] ^= bit_mask
        tampered_env = replace(
            env, signature_b64=base64.b64encode(bytes(raw_sig)).decode("ascii")
        )
        assert signer.verify(payload, tampered_env) is False


@settings(max_examples=15, deadline=None)
@given(payload=st.binary(min_size=2, max_size=256))
def test_hypothesis_payload_tamper_and_alg_mismatch_rejected(
    signers: dict[str, Signer],
    payload: bytes,
) -> None:
    mldsa = signers["ML-DSA-65"]
    ecdsa = signers["ECDSA-P256"]
    env = mldsa.sign(payload)

    tampered_payload = bytes([payload[0] ^ 0x01]) + payload[1:]
    assert mldsa.verify(tampered_payload, env) is False

    mismatched_env = replace(env, alg_id="ECDSA-P256")
    assert mldsa.verify(payload, mismatched_env) is False
    assert ecdsa.verify(payload, mismatched_env) is False

    wrong_ctx_env = replace(env, context="wrong-domain-context")
    assert mldsa.verify(payload, wrong_ctx_env) is False


def test_adversarial_wrong_key_and_hybrid_partial_compromise() -> None:
    victim = HybridSigner()
    attacker = HybridSigner()
    payload = b'{"sender":"alice","recipient":"bob","amount":50}'

    env = victim.sign(payload)
    assert attacker.verify(payload, env) is False

    ec_only = victim.ecdsa.sign(
        payload, context=env.context, nonce=env.nonce, timestamp=env.timestamp
    )
    attacker_pq = attacker.mldsa.sign(
        payload, context=env.context, nonce=env.nonce, timestamp=env.timestamp
    )
    forged_hybrid_sig = base64.b64encode(
        json.dumps(
            {
                "ecdsa_sig_b64": ec_only.signature_b64,
                "mldsa_sig_b64": attacker_pq.signature_b64,
            }
        ).encode("utf-8")
    ).decode("ascii")
    forged_env = replace(env, signature_b64=forged_hybrid_sig)
    assert victim.verify(payload, forged_env) is False

