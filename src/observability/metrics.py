from __future__ import annotations

import os

from opentelemetry import metrics
from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource

_PROVIDER: MeterProvider | None = None


def init_metrics(service_name: str = "crypto-agile-signing-service") -> MeterProvider:
    global _PROVIDER
    if _PROVIDER is not None:
        return _PROVIDER

    resource = Resource.create({"service.name": service_name})
    otlp_endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    readers = []
    if otlp_endpoint:
        exporter = OTLPMetricExporter(endpoint=f"{otlp_endpoint.rstrip('/')}/v1/metrics")
        readers.append(PeriodicExportingMetricReader(exporter, export_interval_millis=5000))

    provider = MeterProvider(resource=resource, metric_readers=readers)
    metrics.set_meter_provider(provider)
    _PROVIDER = provider
    return provider


def shutdown_metrics() -> None:
    global _PROVIDER
    if _PROVIDER is not None:
        _PROVIDER.shutdown()
        _PROVIDER = None


meter = metrics.get_meter("src.crypto.ledger", "1.0.0")

SIGN_DURATION_MS = meter.create_histogram(
    name="crypto.sign.duration",
    unit="ms",
    description="Latency of cryptographic signing operations by algorithm",
)

VERIFY_DURATION_MS = meter.create_histogram(
    name="crypto.verify.duration",
    unit="ms",
    description="Latency of cryptographic signature verification by algorithm",
)

BLOCK_VALIDATION_DURATION_MS = meter.create_histogram(
    name="ledger.block_validation.duration",
    unit="ms",
    description="Latency of full block and chain validation",
)

TX_VERIFICATION_COUNTER = meter.create_counter(
    name="ledger.transactions.verified",
    unit="1",
    description="Count of verified vs rejected transactions",
)