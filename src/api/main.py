from __future__ import annotations

import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from src.api.database import create_db_engine
from src.api.ledger import CryptoAgileLedger
from src.crypto.signers import DEFAULT_CONTEXT, AlgId
from src.observability.metrics import init_metrics, shutdown_metrics


class KeyGenRequest(BaseModel):
    alg_id: AlgId = "ML-DSA-65"


class SignTxRequest(BaseModel):
    alg_id: AlgId = "ML-DSA-65"
    secret_key_b64: str
    public_key_b64: str
    recipient: str
    amount: float = Field(gt=0)
    context: str = DEFAULT_CONTEXT


class EnvelopeModel(BaseModel):
    version: int
    alg_id: AlgId
    key_id: str
    context: str
    nonce: str
    timestamp: float
    signature_b64: str


class NewTransactionRequest(BaseModel):
    sender_pk_b64: str
    recipient: str
    amount: float = Field(gt=0)
    envelope: EnvelopeModel


class RegisterNodesRequest(BaseModel):
    nodes: list[str]


def create_app(ledger: CryptoAgileLedger | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        init_metrics()
        if not hasattr(app.state, "ledger"):
            default_alg_env = os.getenv("DEFAULT_SIGNING_ALG", "ML-DSA-65")
            difficulty_env = int(os.getenv("POW_DIFFICULTY", "2"))
            app.state.ledger = CryptoAgileLedger(
                engine=create_db_engine(),
                default_alg=default_alg_env,  # type: ignore[arg-type]
                difficulty=difficulty_env,
            )
        app.state.node_id = uuid4().hex
        yield
        shutdown_metrics()

    app = FastAPI(
        title="Crypto-Agile Post-Quantum Signing & Ledger Service",
        version="2.0.0",
        description="FIPS 204 ML-DSA-44/65/87, OpenSSL ECDSA P-256, and Hybrid signing ledger.",
        lifespan=lifespan,
    )
    if ledger is not None:
        app.state.ledger = ledger
        app.state.node_id = uuid4().hex

    def get_ledger(request: Request) -> CryptoAgileLedger:
        return request.app.state.ledger  # type: ignore[no-any-return]

    @app.get("/healthz")
    def healthz(request: Request) -> dict[str, Any]:
        ld = get_ledger(request)
        return {
            "status": "ok",
            "default_alg": ld.default_alg,
            "chain_length": len(ld.get_chain()),
            "cumulative_work": ld.cumulative_work(ld.get_chain()),
        }

    @app.post("/keys/generate")
    def generate_keys(body: KeyGenRequest) -> dict[str, str]:
        return CryptoAgileLedger.generate_keypair(body.alg_id)

    @app.post("/transactions/sign")
    def sign_tx(body: SignTxRequest) -> dict[str, Any]:
        try:
            env = CryptoAgileLedger.sign_transaction(
                alg_id=body.alg_id,
                secret_key_b64=body.secret_key_b64,
                public_key_b64=body.public_key_b64,
                recipient=body.recipient,
                amount=body.amount,
                context=body.context,
            )
            return {"envelope": env}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/transactions/new", status_code=201)
    def new_transaction(body: NewTransactionRequest, request: Request) -> dict[str, Any]:
        ld = get_ledger(request)
        try:
            next_block_index = ld.submit_transaction(
                sender_pk_b64=body.sender_pk_b64,
                recipient=body.recipient,
                amount=body.amount,
                envelope_dict=body.envelope.model_dump(),
            )
            return {
                "message": f"Transaction will be added to Block {next_block_index}",
                "block_index": next_block_index,
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/mine")
    def mine(request: Request) -> dict[str, Any]:
        ld = get_ledger(request)
        block = ld.mine_block(miner_address=request.app.state.node_id)
        return {"message": "New Block Forged", "block": block}

    @app.get("/chain")
    def full_chain(request: Request) -> dict[str, Any]:
        ld = get_ledger(request)
        chain = ld.get_chain()
        return {
            "chain": chain,
            "length": len(chain),
            "cumulative_work": ld.cumulative_work(chain),
        }

    @app.post("/nodes/register", status_code=201)
    def register_nodes(body: RegisterNodesRequest, request: Request) -> dict[str, Any]:
        ld = get_ledger(request)
        try:
            total = ld.register_nodes(body.nodes)
            return {"message": "New nodes have been added", "total_nodes": total}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/nodes/resolve")
    def consensus(request: Request) -> dict[str, Any]:
        ld = get_ledger(request)
        replaced = ld.resolve_conflicts()
        chain = ld.get_chain()
        return {
            "message": "Our chain was replaced" if replaced else "Our chain is authoritative",
            "replaced": replaced,
            "cumulative_work": ld.cumulative_work(chain),
            "chain": chain,
        }

    return app


app = create_app()