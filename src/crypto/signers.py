from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Literal, Protocol, runtime_checkable

import oqs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

AlgId = Literal[
    "ECDSA-P256",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "HYBRID-ECDSA-P256-ML-DSA-65",
]

ENVELOPE_VERSION = 1
DEFAULT_CONTEXT = "p2-crypto-agile-ledger-v1"
MAX_CONTEXT_BYTES = 255


@dataclass(frozen=True)
class KeySizes:
    public_key_bytes: int
    secret_key_bytes: int
    signature_bytes: int


# NIST FIPS 204 & SEC1/DER reference sizes
ALGORITHM_SIZES: dict[AlgId, KeySizes] = {
    "ECDSA-P256": KeySizes(public_key_bytes=91, secret_key_bytes=121, signature_bytes=72),
    "ML-DSA-44": KeySizes(public_key_bytes=1312, secret_key_bytes=2560, signature_bytes=2420),
    "ML-DSA-65": KeySizes(public_key_bytes=1952, secret_key_bytes=4032, signature_bytes=3309),
    "ML-DSA-87": KeySizes(public_key_bytes=2592, secret_key_bytes=4896, signature_bytes=4627),
    "HYBRID-ECDSA-P256-ML-DSA-65": KeySizes(
        public_key_bytes=91 + 1952,
        secret_key_bytes=121 + 4032,
        signature_bytes=72 + 3309,
    ),
}


def compute_key_id(public_key: bytes) -> str:
    """Derive deterministic 64-bit key identifier via SHA3-512."""
    return hashlib.sha3_512(public_key).hexdigest()[:16]


def canonical_payload_digest(
    payload: bytes,
    nonce: str,
    timestamp: float,
    context: str,
) -> bytes:
    """Bind payload, replay-protection nonce, timestamp, and context via SHA3-512."""
    ctx_bytes = context.encode("utf-8")
    if len(ctx_bytes) > MAX_CONTEXT_BYTES:
        raise ValueError(f"Context string exceeds {MAX_CONTEXT_BYTES} bytes")
    frame = json.dumps(
        {
            "payload_b64": base64.b64encode(payload).decode("ascii"),
            "nonce": nonce,
            "timestamp": round(timestamp, 6),
            "context": context,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha3_512(frame).digest()


@dataclass(frozen=True)
class SignatureEnvelope:
    version: int
    alg_id: AlgId
    key_id: str
    context: str
    nonce: str
    timestamp: float
    signature_b64: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "alg_id": self.alg_id,
            "key_id": self.key_id,
            "context": self.context,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "signature_b64": self.signature_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignatureEnvelope:
        return cls(
            version=int(data["version"]),
            alg_id=data["alg_id"],
            key_id=str(data["key_id"]),
            context=str(data["context"]),
            nonce=str(data["nonce"]),
            timestamp=float(data["timestamp"]),
            signature_b64=str(data["signature_b64"]),
        )


@runtime_checkable
class Signer(Protocol):
    @property
    def alg_id(self) -> AlgId: ...

    @property
    def public_key(self) -> bytes: ...

    @property
    def secret_key(self) -> bytes: ...

    @property
    def key_id(self) -> str: ...

    def sign(
        self,
        payload: bytes,
        context: str = DEFAULT_CONTEXT,
        nonce: str | None = None,
        timestamp: float | None = None,
    ) -> SignatureEnvelope: ...

    def verify(
        self,
        payload: bytes,
        envelope: SignatureEnvelope,
        public_key: bytes | None = None,
    ) -> bool: ...


class ECDSASigner:
    """Classical OpenSSL-backed NIST P-256 (secp256r1) signer."""

    def __init__(self, secret_key: bytes | None = None) -> None:
        if secret_key is None:
            self._sk = ec.generate_private_key(ec.SECP256R1())
        else:
            loaded = serialization.load_der_private_key(secret_key, password=None)
            if not isinstance(loaded, ec.EllipticCurvePrivateKey):
                raise TypeError("Expected EC private key")
            self._sk = loaded
        self._pk_bytes = self._sk.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._sk_bytes = self._sk.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    @property
    def alg_id(self) -> AlgId:
        return "ECDSA-P256"

    @property
    def public_key(self) -> bytes:
        return self._pk_bytes

    @property
    def secret_key(self) -> bytes:
        return self._sk_bytes

    @property
    def key_id(self) -> str:
        return compute_key_id(self._pk_bytes)

    def sign(
        self,
        payload: bytes,
        context: str = DEFAULT_CONTEXT,
        nonce: str | None = None,
        timestamp: float | None = None,
    ) -> SignatureEnvelope:
        tx_nonce = nonce if nonce is not None else secrets.token_hex(16)
        tx_ts = timestamp if timestamp is not None else time.time()
        digest = canonical_payload_digest(payload, tx_nonce, tx_ts, context)
        raw_sig = self._sk.sign(digest, ec.ECDSA(hashes.SHA3_512()))
        return SignatureEnvelope(
            version=ENVELOPE_VERSION,
            alg_id=self.alg_id,
            key_id=self.key_id,
            context=context,
            nonce=tx_nonce,
            timestamp=tx_ts,
            signature_b64=base64.b64encode(raw_sig).decode("ascii"),
        )

    def verify(
        self,
        payload: bytes,
        envelope: SignatureEnvelope,
        public_key: bytes | None = None,
    ) -> bool:
        if envelope.version != ENVELOPE_VERSION or envelope.alg_id != self.alg_id:
            return False
        pk_bytes = public_key if public_key is not None else self._pk_bytes
        if envelope.key_id != compute_key_id(pk_bytes):
            return False
        try:
            loaded_pk = serialization.load_der_public_key(pk_bytes)
            if not isinstance(loaded_pk, ec.EllipticCurvePublicKey):
                return False
            digest = canonical_payload_digest(
                payload, envelope.nonce, envelope.timestamp, envelope.context
            )
            raw_sig = base64.b64decode(envelope.signature_b64, validate=True)
            loaded_pk.verify(raw_sig, digest, ec.ECDSA(hashes.SHA3_512()))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False


class MLDSASigner:
    """NIST FIPS 204 Module-Lattice-Based Digital Signature (ML-DSA-44/65/87) via liboqs."""

    def __init__(
        self,
        variant: Literal["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] = "ML-DSA-65",
        secret_key: bytes | None = None,
        public_key: bytes | None = None,
    ) -> None:
        self._variant: Literal["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] = variant
        if secret_key is not None:
            self._sk_bytes = secret_key
            if public_key is None:
                raise ValueError("public_key must be provided with an existing ML-DSA secret_key")
            self._pk_bytes = public_key
        else:
            with oqs.Signature(self._variant) as sig_ctx:
                self._pk_bytes = bytes(sig_ctx.generate_keypair())
                self._sk_bytes = bytes(sig_ctx.export_secret_key())

    @property
    def alg_id(self) -> AlgId:
        return self._variant

    @property
    def public_key(self) -> bytes:
        return self._pk_bytes

    @property
    def secret_key(self) -> bytes:
        return self._sk_bytes

    @property
    def key_id(self) -> str:
        return compute_key_id(self._pk_bytes)

    def sign(
        self,
        payload: bytes,
        context: str = DEFAULT_CONTEXT,
        nonce: str | None = None,
        timestamp: float | None = None,
    ) -> SignatureEnvelope:
        tx_nonce = nonce if nonce is not None else secrets.token_hex(16)
        tx_ts = timestamp if timestamp is not None else time.time()
        digest = canonical_payload_digest(payload, tx_nonce, tx_ts, context)
        ctx_bytes = context.encode("utf-8")
        with oqs.Signature(self._variant, secret_key=self._sk_bytes) as sig_ctx:
            raw_sig = bytes(sig_ctx.sign_with_ctx_str(digest, ctx_bytes))
        return SignatureEnvelope(
            version=ENVELOPE_VERSION,
            alg_id=self.alg_id,
            key_id=self.key_id,
            context=context,
            nonce=tx_nonce,
            timestamp=tx_ts,
            signature_b64=base64.b64encode(raw_sig).decode("ascii"),
        )

    def verify(
        self,
        payload: bytes,
        envelope: SignatureEnvelope,
        public_key: bytes | None = None,
    ) -> bool:
        if envelope.version != ENVELOPE_VERSION or envelope.alg_id != self.alg_id:
            return False
        pk_bytes = public_key if public_key is not None else self._pk_bytes
        if envelope.key_id != compute_key_id(pk_bytes):
            return False
        expected_sig_len = ALGORITHM_SIZES[self._variant].signature_bytes
        try:
            raw_sig = base64.b64decode(envelope.signature_b64, validate=True)
            if len(raw_sig) != expected_sig_len:
                return False
            digest = canonical_payload_digest(
                payload, envelope.nonce, envelope.timestamp, envelope.context
            )
            ctx_bytes = envelope.context.encode("utf-8")
            with oqs.Signature(self._variant) as verifier:
                return bool(verifier.verify_with_ctx_str(digest, raw_sig, ctx_bytes, pk_bytes))
        except (ValueError, TypeError, RuntimeError):
            return False


class MLDSA65Signer(MLDSASigner):
    """Convenience typed wrapper for NIST Level 3 ML-DSA-65 (pk=1952B, sk=4032B, sig=3309B)."""

    def __init__(
        self,
        secret_key: bytes | None = None,
        public_key: bytes | None = None,
    ) -> None:
        super().__init__(variant="ML-DSA-65", secret_key=secret_key, public_key=public_key)


class HybridSigner:
    """Dual classical + post-quantum signer (ECDSA-P256 AND ML-DSA-65). Both must verify."""

    def __init__(
        self,
        ecdsa_signer: ECDSASigner | None = None,
        mldsa_signer: MLDSA65Signer | None = None,
    ) -> None:
        self.ecdsa = ecdsa_signer if ecdsa_signer is not None else ECDSASigner()
        self.mldsa = mldsa_signer if mldsa_signer is not None else MLDSA65Signer()

    @property
    def alg_id(self) -> AlgId:
        return "HYBRID-ECDSA-P256-ML-DSA-65"

    @property
    def public_key(self) -> bytes:
        return self.pack_public_keys(self.ecdsa.public_key, self.mldsa.public_key)

    @property
    def secret_key(self) -> bytes:
        return self.ecdsa.secret_key + self.mldsa.secret_key

    @property
    def key_id(self) -> str:
        return compute_key_id(self.public_key)

    @staticmethod
    def pack_public_keys(ecdsa_pk: bytes, mldsa_pk: bytes) -> bytes:
        return len(ecdsa_pk).to_bytes(2, "big") + ecdsa_pk + mldsa_pk

    @staticmethod
    def unpack_public_keys(packed_pk: bytes) -> tuple[bytes, bytes]:
        if len(packed_pk) < 4:
            raise ValueError("Packed hybrid public key too short")
        ecdsa_len = int.from_bytes(packed_pk[:2], "big")
        if len(packed_pk) <= 2 + ecdsa_len:
            raise ValueError("Malformed hybrid public key length prefix")
        return packed_pk[2 : 2 + ecdsa_len], packed_pk[2 + ecdsa_len :]

    def sign(
        self,
        payload: bytes,
        context: str = DEFAULT_CONTEXT,
        nonce: str | None = None,
        timestamp: float | None = None,
    ) -> SignatureEnvelope:
        tx_nonce = nonce if nonce is not None else secrets.token_hex(16)
        tx_ts = timestamp if timestamp is not None else time.time()
        ec_env = self.ecdsa.sign(payload, context=context, nonce=tx_nonce, timestamp=tx_ts)
        pq_env = self.mldsa.sign(payload, context=context, nonce=tx_nonce, timestamp=tx_ts)
        combined_payload = json.dumps(
            {
                "ecdsa_sig_b64": ec_env.signature_b64,
                "mldsa_sig_b64": pq_env.signature_b64,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        return SignatureEnvelope(
            version=ENVELOPE_VERSION,
            alg_id=self.alg_id,
            key_id=self.key_id,
            context=context,
            nonce=tx_nonce,
            timestamp=tx_ts,
            signature_b64=base64.b64encode(combined_payload).decode("ascii"),
        )

    def verify(
        self,
        payload: bytes,
        envelope: SignatureEnvelope,
        public_key: bytes | None = None,
    ) -> bool:
        if envelope.version != ENVELOPE_VERSION or envelope.alg_id != self.alg_id:
            return False
        pk_bytes = public_key if public_key is not None else self.public_key
        if envelope.key_id != compute_key_id(pk_bytes):
            return False
        try:
            ec_pk, pq_pk = self.unpack_public_keys(pk_bytes)
            raw_combined = base64.b64decode(envelope.signature_b64, validate=True)
            parts = json.loads(raw_combined.decode("utf-8"))
            ec_env = SignatureEnvelope(
                version=ENVELOPE_VERSION,
                alg_id="ECDSA-P256",
                key_id=compute_key_id(ec_pk),
                context=envelope.context,
                nonce=envelope.nonce,
                timestamp=envelope.timestamp,
                signature_b64=str(parts["ecdsa_sig_b64"]),
            )
            pq_env = SignatureEnvelope(
                version=ENVELOPE_VERSION,
                alg_id="ML-DSA-65",
                key_id=compute_key_id(pq_pk),
                context=envelope.context,
                nonce=envelope.nonce,
                timestamp=envelope.timestamp,
                signature_b64=str(parts["mldsa_sig_b64"]),
            )
            return self.ecdsa.verify(payload, ec_env, public_key=ec_pk) and self.mldsa.verify(
                payload, pq_env, public_key=pq_pk
            )
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            return False

