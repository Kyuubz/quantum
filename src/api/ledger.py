from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import delete, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from src.api.database import (
    BlockRecord,
    ConsumedNonceRecord,
    PeerNodeRecord,
    PendingTransactionRecord,
    create_db_engine,
    init_db,
)
from src.crypto.signers import (
    DEFAULT_CONTEXT,
    AlgId,
    ECDSASigner,
    HybridSigner,
    MLDSA65Signer,
    MLDSASigner,
    SignatureEnvelope,
    Signer,
)
from src.observability.metrics import (
    BLOCK_VALIDATION_DURATION_MS,
    SIGN_DURATION_MS,
    TX_VERIFICATION_COUNTER,
    VERIFY_DURATION_MS,
)

MAX_CLOCK_SKEW_SECONDS = 300.0


def get_signer_for_alg(alg_id: AlgId) -> Signer:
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


def canonical_tx_bytes(sender_pk_b64: str, recipient: str, amount: float) -> bytes:
    return json.dumps(
        {
            "sender_pk_b64": sender_pk_b64,
            "recipient": recipient,
            "amount": round(float(amount), 8),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def verify_envelope_with_public_key(
    payload: bytes,
    envelope: SignatureEnvelope,
    public_key_bytes: bytes,
) -> bool:
    start_ns = time.perf_counter_ns()
    verifier = get_signer_for_alg(envelope.alg_id)
    valid = verifier.verify(payload, envelope, public_key=public_key_bytes)
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1e6
    VERIFY_DURATION_MS.record(elapsed_ms, {"alg_id": envelope.alg_id, "valid": str(valid)})
    TX_VERIFICATION_COUNTER.add(1, {"alg_id": envelope.alg_id, "valid": str(valid)})
    return valid


class CryptoAgileLedger:
    def __init__(
        self,
        engine: Engine | None = None,
        default_alg: AlgId = "ML-DSA-65",
        difficulty: int = 2,
    ) -> None:
        self.engine = engine if engine is not None else create_db_engine()
        self.session_factory: sessionmaker[Session] = init_db(self.engine)
        self.default_alg: AlgId = default_alg
        self.difficulty = difficulty
        self._ensure_genesis()

    def _ensure_genesis(self) -> None:
        with self.session_factory() as session:
            existing = session.scalar(select(BlockRecord).where(BlockRecord.index == 1))
            if existing is not None:
                return
            genesis = {
                "index": 1,
                "timestamp": 1700000000.0,
                "transactions": [],
                "proof": 100,
                "difficulty": 1,
                "previous_hash": "0" * 128,
            }
            block_hash = self.hash_block(genesis)
            session.add(
                BlockRecord(
                    index=1,
                    timestamp=genesis["timestamp"],
                    proof=100,
                    difficulty=1,
                    previous_hash=genesis["previous_hash"],
                    block_hash=block_hash,
                    transactions_json="[]",
                )
            )
            session.commit()

    @staticmethod
    def hash_block(block: dict[str, Any]) -> str:
        canonical = {
            "index": block["index"],
            "timestamp": round(float(block["timestamp"]), 6),
            "transactions": block["transactions"],
            "proof": block["proof"],
            "difficulty": block["difficulty"],
            "previous_hash": block["previous_hash"],
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha3_512(encoded).hexdigest()

    @staticmethod
    def valid_proof(last_proof: int, proof: int, last_hash: str, difficulty: int) -> bool:
        guess = f"{last_proof}:{proof}:{last_hash}".encode()
        return hashlib.sha3_512(guess).hexdigest().startswith("0" * difficulty)

    @staticmethod
    def cumulative_work(chain: list[dict[str, Any]]) -> int:
        return sum(1 << int(b.get("difficulty", 1)) for b in chain)

    def get_chain(self) -> list[dict[str, Any]]:
        with self.session_factory() as session:
            rows = session.scalars(select(BlockRecord).order_by(BlockRecord.index.asc())).all()
            return [
                {
                    "index": r.index,
                    "timestamp": r.timestamp,
                    "transactions": json.loads(r.transactions_json),
                    "proof": r.proof,
                    "difficulty": r.difficulty,
                    "previous_hash": r.previous_hash,
                    "hash": r.block_hash,
                }
                for r in rows
            ]

    def get_pending_transactions(self) -> list[dict[str, Any]]:
        with self.session_factory() as session:
            rows = session.scalars(
                select(PendingTransactionRecord).order_by(PendingTransactionRecord.id.asc())
            ).all()
            return [json.loads(r.payload_json) for r in rows]

    def submit_transaction(
        self,
        sender_pk_b64: str,
        recipient: str,
        amount: float,
        envelope_dict: dict[str, Any],
        now: float | None = None,
    ) -> int:
        if amount <= 0:
            raise ValueError("Transaction amount must be positive")
        envelope = SignatureEnvelope.from_dict(envelope_dict)
        current_ts = now if now is not None else time.time()
        if abs(current_ts - envelope.timestamp) > MAX_CLOCK_SKEW_SECONDS:
            raise ValueError("Transaction timestamp outside allowed clock-skew window")

        try:
            pk_bytes = base64.b64decode(sender_pk_b64, validate=True)
        except Exception as exc:
            raise ValueError("Invalid base64 sender public key") from exc

        payload = canonical_tx_bytes(sender_pk_b64, recipient, amount)
        if not verify_envelope_with_public_key(payload, envelope, pk_bytes):
            raise ValueError("Cryptographic signature verification failed")

        tx_record: dict[str, Any] = {
            "sender_pk_b64": sender_pk_b64,
            "recipient": recipient,
            "amount": round(float(amount), 8),
            "envelope": envelope.to_dict(),
            "is_coinbase": False,
        }
        tx_hash = hashlib.sha3_512(
            json.dumps(tx_record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        with self.session_factory() as session:
            try:
                session.add(
                    ConsumedNonceRecord(
                        key_id=envelope.key_id,
                        nonce=envelope.nonce,
                        timestamp=envelope.timestamp,
                    )
                )
                session.add(
                    PendingTransactionRecord(
                        tx_hash=tx_hash,
                        payload_json=json.dumps(tx_record, separators=(",", ":")),
                    )
                )
                session.commit()
            except IntegrityError as exc:
                session.rollback()
                raise ValueError("Replay detected: nonce already consumed") from exc

            last_idx = session.scalar(select(BlockRecord.index).order_by(BlockRecord.index.desc()))
            return int(last_idx or 1) + 1

    def mine_block(self, miner_address: str) -> dict[str, Any]:
        chain = self.get_chain()
        last_block = chain[-1]
        last_hash = last_block["hash"]
        proof = 0
        while not self.valid_proof(last_block["proof"], proof, last_hash, self.difficulty):
            proof += 1

        pending = self.get_pending_transactions()
        coinbase_tx: dict[str, Any] = {
            "sender_pk_b64": "COINBASE",
            "recipient": miner_address,
            "amount": 1.0,
            "envelope": None,
            "is_coinbase": True,
        }
        all_txs = pending + [coinbase_tx]
        new_index = int(last_block["index"]) + 1
        new_ts = round(time.time(), 6)
        block_body: dict[str, Any] = {
            "index": new_index,
            "timestamp": new_ts,
            "transactions": all_txs,
            "proof": proof,
            "difficulty": self.difficulty,
            "previous_hash": last_hash,
        }
        block_hash = self.hash_block(block_body)
        block_body["hash"] = block_hash

        with self.session_factory() as session:
            session.add(
                BlockRecord(
                    index=new_index,
                    timestamp=new_ts,
                    proof=proof,
                    difficulty=self.difficulty,
                    previous_hash=last_hash,
                    block_hash=block_hash,
                    transactions_json=json.dumps(all_txs, separators=(",", ":")),
                )
            )
            session.execute(delete(PendingTransactionRecord))
            session.commit()

        return block_body

    def valid_chain(self, chain: list[dict[str, Any]]) -> bool:
        start_ns = time.perf_counter_ns()
        if not chain:
            return False
        for i in range(1, len(chain)):
            prev_block = chain[i - 1]
            curr_block = chain[i]
            expected_prev_hash = self.hash_block(prev_block)
            if curr_block["previous_hash"] != expected_prev_hash:
                BLOCK_VALIDATION_DURATION_MS.record(
                    (time.perf_counter_ns() - start_ns) / 1e6, {"valid": "False"}
                )
                return False
            diff = int(curr_block.get("difficulty", 1))
            if not self.valid_proof(
                prev_block["proof"], curr_block["proof"], expected_prev_hash, diff
            ):
                BLOCK_VALIDATION_DURATION_MS.record(
                    (time.perf_counter_ns() - start_ns) / 1e6, {"valid": "False"}
                )
                return False
            for tx in curr_block["transactions"]:
                if tx.get("is_coinbase"):
                    continue
                env = SignatureEnvelope.from_dict(tx["envelope"])
                pk_bytes = base64.b64decode(tx["sender_pk_b64"], validate=True)
                payload = canonical_tx_bytes(tx["sender_pk_b64"], tx["recipient"], tx["amount"])
                if not verify_envelope_with_public_key(payload, env, pk_bytes):
                    BLOCK_VALIDATION_DURATION_MS.record(
                        (time.perf_counter_ns() - start_ns) / 1e6, {"valid": "False"}
                    )
                    return False

        BLOCK_VALIDATION_DURATION_MS.record(
            (time.perf_counter_ns() - start_ns) / 1e6, {"valid": "True"}
        )
        return True

    def register_nodes(self, addresses: list[str]) -> list[str]:
        with self.session_factory() as session:
            for raw_addr in addresses:
                parsed = urlparse(raw_addr if "://" in raw_addr else f"http://{raw_addr}")
                netloc = parsed.netloc or parsed.path
                if not netloc:
                    raise ValueError(f"Invalid peer address: {raw_addr}")
                if session.get(PeerNodeRecord, netloc) is None:
                    session.add(PeerNodeRecord(address=netloc, active=True))
            session.commit()
            return list(session.scalars(select(PeerNodeRecord.address)).all())

    def resolve_conflicts(self) -> bool:
        """Resolve forks using highest cumulative proof-of-work (heaviest valid chain)."""
        local_chain = self.get_chain()
        best_chain: list[dict[str, Any]] | None = None
        best_work = self.cumulative_work(local_chain)

        with self.session_factory() as session:
            peers = list(session.scalars(select(PeerNodeRecord.address)).all())

        for peer in peers:
            try:
                resp = httpx.get(f"http://{peer}/chain", timeout=3.0)
                if resp.status_code != 200:
                    continue
                candidate = resp.json().get("chain", [])
                candidate_work = self.cumulative_work(candidate)
                if candidate_work > best_work and self.valid_chain(candidate):
                    best_work = candidate_work
                    best_chain = candidate
            except httpx.HTTPError:
                continue

        if best_chain is None:
            return False

        with self.session_factory() as session:
            session.execute(delete(BlockRecord))
            for blk in best_chain:
                blk_hash = blk.get("hash") or self.hash_block(blk)
                session.add(
                    BlockRecord(
                        index=int(blk["index"]),
                        timestamp=float(blk["timestamp"]),
                        proof=int(blk["proof"]),
                        difficulty=int(blk.get("difficulty", 1)),
                        previous_hash=str(blk["previous_hash"]),
                        block_hash=str(blk_hash),
                        transactions_json=json.dumps(blk["transactions"], separators=(",", ":")),
                    )
                )
            session.commit()
        return True

    @staticmethod
    def generate_keypair(alg_id: AlgId) -> dict[str, str]:
        signer = get_signer_for_alg(alg_id)
        return {
            "alg_id": signer.alg_id,
            "key_id": signer.key_id,
            "public_key_b64": base64.b64encode(signer.public_key).decode("ascii"),
            "secret_key_b64": base64.b64encode(signer.secret_key).decode("ascii"),
        }

    @staticmethod
    def sign_transaction(
        alg_id: AlgId,
        secret_key_b64: str,
        public_key_b64: str,
        recipient: str,
        amount: float,
        context: str = DEFAULT_CONTEXT,
    ) -> dict[str, Any]:
        sk_bytes = base64.b64decode(secret_key_b64, validate=True)
        pk_bytes = base64.b64decode(public_key_b64, validate=True)
        signer: Signer
        if alg_id == "ECDSA-P256":
            signer = ECDSASigner(secret_key=sk_bytes)
        elif alg_id == "ML-DSA-44" or alg_id == "ML-DSA-65" or alg_id == "ML-DSA-87":
            signer = MLDSASigner(variant=alg_id, secret_key=sk_bytes, public_key=pk_bytes)
        elif alg_id == "HYBRID-ECDSA-P256-ML-DSA-65":
            ec_pk, pq_pk = HybridSigner.unpack_public_keys(pk_bytes)
            # PKCS8 DER EC private key is 121 bytes for P-256
            ec_sk = sk_bytes[:-4032]
            pq_sk = sk_bytes[-4032:]
            signer = HybridSigner(
                ecdsa_signer=ECDSASigner(secret_key=ec_sk),
                mldsa_signer=MLDSA65Signer(secret_key=pq_sk, public_key=pq_pk),
            )
            assert signer.ecdsa.public_key == ec_pk
        else:
            raise ValueError(f"Unsupported algorithm: {alg_id}")

        payload = canonical_tx_bytes(public_key_b64, recipient, amount)
        start_ns = time.perf_counter_ns()
        envelope = signer.sign(payload, context=context)
        SIGN_DURATION_MS.record(
            (time.perf_counter_ns() - start_ns) / 1e6, {"alg_id": signer.alg_id}
        )
        return envelope.to_dict()