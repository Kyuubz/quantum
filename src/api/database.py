from __future__ import annotations

import os

from sqlalchemy import Boolean, Float, Integer, String, Text, UniqueConstraint, create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


class Base(DeclarativeBase):
    pass


class BlockRecord(Base):
    __tablename__ = "blocks"

    index: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    timestamp: Mapped[float] = mapped_column(Float, nullable=False)
    proof: Mapped[int] = mapped_column(Integer, nullable=False)
    difficulty: Mapped[int] = mapped_column(Integer, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    block_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    transactions_json: Mapped[str] = mapped_column(Text, nullable=False)


class PendingTransactionRecord(Base):
    __tablename__ = "pending_transactions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tx_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)


class ConsumedNonceRecord(Base):
    __tablename__ = "consumed_nonces"
    __table_args__ = (UniqueConstraint("key_id", "nonce", name="uq_key_nonce"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    timestamp: Mapped[float] = mapped_column(Float, nullable=False)


class PeerNodeRecord(Base):
    __tablename__ = "peer_nodes"

    address: Mapped[str] = mapped_column(String(255), primary_key=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


def create_db_engine(database_url: str | None = None) -> Engine:
    url: str = database_url if database_url is not None else os.getenv(
        "DATABASE_URL", "sqlite:///./ledger.db"
    )
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args, future=True)


def init_db(engine: Engine) -> sessionmaker[Session]:
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)