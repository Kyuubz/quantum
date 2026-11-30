from __future__ import annotations

from src.bridge.p1_signer import InMemoryDeadLetterSink, P1TelemetryBridge
from src.crypto.signers import HybridSigner, MLDSA65Signer


def test_p1_bridge_signs_and_verifies_valid_telemetry_event() -> None:
    dlq = InMemoryDeadLetterSink()
    bridge = P1TelemetryBridge(signer=MLDSA65Signer(), dlq_sink=dlq)

    event = {
        "match_id": 8658,
        "event_id": "evt-001",
        "event_type": "GOAL",
        "minute": 67,
        "team": "Arsenal",
    }
    wire_msg = bridge.sign_event(event).to_wire_dict()

    assert bridge.verify_or_dead_letter(wire_msg) is True
    assert len(dlq.dead_letters) == 0


def test_p1_bridge_routes_tampered_event_to_service_bus_dlq_as_poison_pill() -> None:
    dlq = InMemoryDeadLetterSink()
    bridge = P1TelemetryBridge(signer=HybridSigner(), dlq_sink=dlq)

    event = {
        "match_id": 8658,
        "event_id": "evt-002",
        "event_type": "SHOT",
        "minute": 71,
        "xg": 0.42,
    }
    wire_msg = bridge.sign_event(event).to_wire_dict()

    # Adversary tampers with xG value in transit
    wire_msg["event"]["xg"] = 0.99

    assert bridge.verify_or_dead_letter(wire_msg) is False
    assert len(dlq.dead_letters) == 1
    assert dlq.dead_letters[0]["dead_letter_reason"] == "PoisonPillValidationError"