from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any, Protocol

from opentelemetry import metrics

from src.crypto.signers import SignatureEnvelope, Signer

P1_TELEMETRY_CONTEXT = "p1-tactical-telemetry-v1"

_meter = metrics.get_meter("src.bridge.p1_signer", "1.0.0")
BRIDGE_VERIFIED_COUNTER = _meter.create_counter(
    name="bridge.telemetry.verified",
    unit="1",
    description="Count of P1 telemetry events verified by P2 bridge",
)
BRIDGE_DLQ_COUNTER = _meter.create_counter(
    name="bridge.dlq.poison_pill",
    unit="1",
    description="Count of failed P1 events routed to Service Bus DLQ as poison pills",
)


class DeadLetterSink(Protocol):
    """Abstraction over Azure Service Bus receiver.dead_letter_message()."""

    def dead_letter(
        self,
        raw_message: dict[str, Any],
        reason: str,
        error_description: str,
    ) -> None: ...


class InMemoryDeadLetterSink:
    """Local/test DLQ sink mirroring Azure Service Bus $deadletterqueue settlement."""

    def __init__(self) -> None:
        self.dead_letters: list[dict[str, Any]] = []

    def dead_letter(
        self,
        raw_message: dict[str, Any],
        reason: str,
        error_description: str,
    ) -> None:
        self.dead_letters.append(
            {
                "message": raw_message,
                "dead_letter_reason": reason,
                "dead_letter_error_description": error_description,
            }
        )


@dataclass(frozen=True)
class SignedTelemetryMessage:
    event: dict[str, Any]
    signer_pk_b64: str
    envelope: dict[str, Any]

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "event": self.event,
            "signer_pk_b64": self.signer_pk_b64,
            "envelope": self.envelope,
        }


def canonical_event_bytes(event: dict[str, Any]) -> bytes:
    return json.dumps(event, sort_keys=True, separators=(",", ":")).encode("utf-8")


class P1TelemetryBridge:
    """Signs Project 1 football telemetry events and quarantines invalid envelopes to DLQ."""

    def __init__(
        self,
        signer: Signer,
        dlq_sink: DeadLetterSink | None = None,
        context: str = P1_TELEMETRY_CONTEXT,
    ) -> None:
        self.signer = signer
        self.dlq_sink: DeadLetterSink = (
            dlq_sink if dlq_sink is not None else InMemoryDeadLetterSink()
        )
        self.context = context

    def sign_event(self, event: dict[str, Any]) -> SignedTelemetryMessage:
        payload = canonical_event_bytes(event)
        envelope = self.signer.sign(payload, context=self.context)
        return SignedTelemetryMessage(
            event=event,
            signer_pk_b64=base64.b64encode(self.signer.public_key).decode("ascii"),
            envelope=envelope.to_dict(),
        )

    def verify_or_dead_letter(self, wire_message: dict[str, Any]) -> bool:
        try:
            event = wire_message["event"]
            if not isinstance(event, dict):
                raise ValueError("Missing or malformed event object")
            pk_bytes = base64.b64decode(str(wire_message["signer_pk_b64"]), validate=True)
            envelope = SignatureEnvelope.from_dict(wire_message["envelope"])
            if envelope.context != self.context:
                raise ValueError(f"Unexpected telemetry context: {envelope.context}")
            payload = canonical_event_bytes(event)
            if not self.signer.verify(payload, envelope, public_key=pk_bytes):
                raise ValueError("Post-quantum / hybrid signature verification failed")
        except Exception as exc:
            BRIDGE_VERIFIED_COUNTER.add(1, {"valid": "False"})
            BRIDGE_DLQ_COUNTER.add(1, {"reason": "PoisonPillValidationError"})
            self.dlq_sink.dead_letter(
                raw_message=wire_message,
                reason="PoisonPillValidationError",
                error_description=str(exc),
            )
            return False

        BRIDGE_VERIFIED_COUNTER.add(1, {"valid": "True"})
        return True