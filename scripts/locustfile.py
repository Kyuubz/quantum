from __future__ import annotations

import base64
import random

from locust import HttpUser, between, task

from src.api.ledger import canonical_tx_bytes
from src.crypto.signers import ECDSASigner, HybridSigner, MLDSA65Signer, Signer


class LedgerTransactionUser(HttpUser):
    """Load generator measuring /transactions/new TPS and block-size growth under PQC."""

    wait_time = between(0.05, 0.2)

    def on_start(self) -> None:
        self.signers: list[Signer] = [
            ECDSASigner(),
            MLDSA65Signer(),
            HybridSigner(),
        ]

    @task(10)
    def submit_signed_transaction(self) -> None:
        signer = random.choice(self.signers)
        pk_b64 = base64.b64encode(signer.public_key).decode("ascii")
        recipient = f"node-wallet-{random.randint(1, 50)}"
        amount = round(random.uniform(1.0, 100.0), 2)
        payload = canonical_tx_bytes(pk_b64, recipient, amount)
        envelope = signer.sign(payload)

        self.client.post(
            "/transactions/new",
            json={
                "sender_pk_b64": pk_b64,
                "recipient": recipient,
                "amount": amount,
                "envelope": envelope.to_dict(),
            },
            name=f"/transactions/new [{signer.alg_id}]",
        )

    @task(1)
    def mine_pending_block(self) -> None:
        self.client.post("/mine", name="/mine")