from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from src.api.database import create_db_engine
from src.api.ledger import CryptoAgileLedger
from src.api.main import create_app


def make_test_client(tmp_path: Path, difficulty: int = 1) -> TestClient:
    db_path = tmp_path / "test_ledger.db"
    engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
    ledger = CryptoAgileLedger(engine=engine, default_alg="ML-DSA-65", difficulty=difficulty)
    return TestClient(create_app(ledger=ledger))


def test_end_to_end_mldsa65_and_hybrid_transactions_and_mining(tmp_path: Path) -> None:
    client = make_test_client(tmp_path)

    for alg_id in ("ECDSA-P256", "ML-DSA-65", "HYBRID-ECDSA-P256-ML-DSA-65"):
        keys = client.post("/keys/generate", json={"alg_id": alg_id}).json()
        signed = client.post(
            "/transactions/sign",
            json={
                "alg_id": alg_id,
                "secret_key_b64": keys["secret_key_b64"],
                "public_key_b64": keys["public_key_b64"],
                "recipient": "treasury",
                "amount": 25.5,
            },
        ).json()

        submit = client.post(
            "/transactions/new",
            json={
                "sender_pk_b64": keys["public_key_b64"],
                "recipient": "treasury",
                "amount": 25.5,
                "envelope": signed["envelope"],
            },
        )
        assert submit.status_code == 201

    mined = client.post("/mine")
    assert mined.status_code == 200
    assert len(mined.json()["block"]["transactions"]) == 4  # 3 txs + 1 coinbase

    chain_resp = client.get("/chain").json()
    assert chain_resp["length"] == 2
    assert chain_resp["cumulative_work"] == 4  # genesis (2^1) + block 2 (2^1)


def test_replay_protection_and_stale_timestamp_rejected(tmp_path: Path) -> None:
    client = make_test_client(tmp_path)
    keys = client.post("/keys/generate", json={"alg_id": "ML-DSA-65"}).json()
    signed = client.post(
        "/transactions/sign",
        json={
            "alg_id": "ML-DSA-65",
            "secret_key_b64": keys["secret_key_b64"],
            "public_key_b64": keys["public_key_b64"],
            "recipient": "bob",
            "amount": 10.0,
        },
    ).json()

    tx_body = {
        "sender_pk_b64": keys["public_key_b64"],
        "recipient": "bob",
        "amount": 10.0,
        "envelope": signed["envelope"],
    }
    first = client.post("/transactions/new", json=tx_body)
    assert first.status_code == 201

    # Exact replay with same nonce must fail
    replay = client.post("/transactions/new", json=tx_body)
    assert replay.status_code == 400
    assert "Replay detected" in replay.json()["detail"]

    # Stale timestamp outside clock-skew window must fail
    stale_env = dict(signed["envelope"])
    stale_env["timestamp"] = time.time() - 9999.0
    stale = client.post(
        "/transactions/new",
        json={
            "sender_pk_b64": keys["public_key_b64"],
            "recipient": "bob",
            "amount": 10.0,
            "envelope": stale_env,
        },
    )
    assert stale.status_code == 400
    assert "clock-skew" in stale.json()["detail"]


def test_cumulative_work_fork_resolution_beats_longer_low_work_chain(tmp_path: Path) -> None:
    low_diff = CryptoAgileLedger(
        engine=create_db_engine(f"sqlite:///{(tmp_path / 'low.db').as_posix()}"),
        difficulty=1,
    )
    high_diff = CryptoAgileLedger(
        engine=create_db_engine(f"sqlite:///{(tmp_path / 'high.db').as_posix()}"),
        difficulty=3,
    )

    # Low-difficulty chain has 4 blocks (work = 2 + 2 + 2 + 2 = 8)
    for _ in range(3):
        low_diff.mine_block("low-miner")

    # High-difficulty chain has only 3 blocks, but higher cumulative work (2 + 8 + 8 = 18)
    for _ in range(2):
        high_diff.mine_block("high-miner")

    assert len(low_diff.get_chain()) > len(high_diff.get_chain())
    assert high_diff.cumulative_work(high_diff.get_chain()) > low_diff.cumulative_work(
        low_diff.get_chain()
    )
    assert low_diff.valid_chain(high_diff.get_chain()) is True