from dataclasses import dataclass
from typing import Optional

from portdrift.models.schema import Severity


@dataclass(frozen=True)
class ServiceSignature:
    port: int
    protocol: str
    service_name: str
    severity: Severity
    risk_summary: str


HIGH_RISK_SIGNATURES: dict[tuple[int, str], ServiceSignature] = {
    (2375, "tcp"): ServiceSignature(
        port=2375,
        protocol="tcp",
        service_name="Docker Daemon API (Unencrypted TCP)",
        severity=Severity.CRITICAL,
        risk_summary="Unauthenticated root-equivalent container creation on host.",
    ),
    (11434, "tcp"): ServiceSignature(
        port=11434,
        protocol="tcp",
        service_name="Ollama LLM Inference API",
        severity=Severity.CRITICAL,
        risk_summary="No built-in auth; allows unauthenticated prompting, model swaps, and API key theft.",
    ),
    (6379, "tcp"): ServiceSignature(
        port=6379,
        protocol="tcp",
        service_name="Redis In-Memory Store",
        severity=Severity.CRITICAL,
        risk_summary="Unauthenticated memory access and arbitrary file write via CONFIG SET.",
    ),
    (9200, "tcp"): ServiceSignature(
        port=9200,
        protocol="tcp",
        service_name="Elasticsearch / OpenSearch HTTP API",
        severity=Severity.CRITICAL,
        risk_summary="Full index read/write/delete access if security plugin is disabled.",
    ),
    (27017, "tcp"): ServiceSignature(
        port=27017,
        protocol="tcp",
        service_name="MongoDB Database",
        severity=Severity.CRITICAL,
        risk_summary="Direct database enumeration and wipe risk when bound externally.",
    ),
    (5432, "tcp"): ServiceSignature(
        port=5432,
        protocol="tcp",
        service_name="PostgreSQL Database",
        severity=Severity.HIGH,
        risk_summary="Database port exposed to external brute-force or weak credentials.",
    ),
    (3306, "tcp"): ServiceSignature(
        port=3306,
        protocol="tcp",
        service_name="MySQL / MariaDB Database",
        severity=Severity.HIGH,
        risk_summary="Database port exposed to external network.",
    ),
    (5678, "tcp"): ServiceSignature(
        port=5678,
        protocol="tcp",
        service_name="n8n Workflow Automation",
        severity=Severity.HIGH,
        risk_summary="Automation control plane holding integrated API/DB credentials.",
    ),
    (9222, "tcp"): ServiceSignature(
        port=9222,
        protocol="tcp",
        service_name="Chrome / Chromium DevTools Debugger",
        severity=Severity.CRITICAL,
        risk_summary="Remote browser session hijacking and arbitrary local code execution.",
    ),
    (8000, "tcp"): ServiceSignature(
        port=8000,
        protocol="tcp",
        service_name="Internal HTTP / vLLM / MCP Bridge",
        severity=Severity.HIGH,
        risk_summary="Common development or AI bridge port often deployed without auth.",
    ),
}


def lookup_signature(port: int, protocol: str) -> Optional[ServiceSignature]:
    return HIGH_RISK_SIGNATURES.get((port, protocol.lower()))