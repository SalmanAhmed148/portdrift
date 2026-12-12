import json
from typer.testing import CliRunner

from portdrift.cli import app
from portdrift.models.schema import (
    DriftFinding,
    FirewallSnapshot,
    InterfaceRole,
    NetworkInterface,
    Severity,
    Verdict,
)

runner = CliRunner()


def test_jsonl_emits_nothing_when_zero_findings(monkeypatch) -> None:
    monkeypatch.setattr(
        "portdrift.cli.collect_interfaces",
        lambda: [NetworkInterface(name="lo", role=InterfaceRole.LOOPBACK, ipv4_addresses=["127.0.0.1"])],
    )
    monkeypatch.setattr("portdrift.cli.collect_sockets", lambda: [])
    monkeypatch.setattr("portdrift.cli.collect_firewall", lambda: FirewallSnapshot())
    monkeypatch.setattr("portdrift.cli.collect_docker_containers", lambda: [])
    monkeypatch.setattr("portdrift.cli.analyze_exposure", lambda **kwargs: [])

    result = runner.invoke(app, ["audit", "--jsonl"])
    assert result.exit_code == 0
    assert result.stdout == ""


def test_jsonl_emits_one_valid_json_line_per_finding(monkeypatch) -> None:
    monkeypatch.setattr(
        "portdrift.cli.collect_interfaces",
        lambda: [NetworkInterface(name="eth0", role=InterfaceRole.EXTERNAL, ipv4_addresses=["203.0.113.10"])],
    )
    monkeypatch.setattr("portdrift.cli.collect_sockets", lambda: [])
    monkeypatch.setattr(
        "portdrift.cli.collect_firewall",
        lambda: FirewallSnapshot(ufw_active=True, ufw_default_incoming="deny"),
    )
    monkeypatch.setattr("portdrift.cli.collect_docker_containers", lambda: [])

    mock_findings = [
        DriftFinding(
            rule_id="DRIFT-001",
            severity=Severity.CRITICAL,
            verdict=Verdict.CONFIRMED_REACHABLE,
            title="Docker NAT bypasses active UFW deny on 16379/tcp",
            protocol="tcp",
            ip_version=4,
            bind_address="0.0.0.0",
            host_port=16379,
            owner="container:redis (redis:alpine)",
            packet_path="eth0 -> DNAT -> FORWARD",
            remediation=["-p 127.0.0.1:16379:6379/tcp"],
        ),
        DriftFinding(
            rule_id="DRIFT-001",
            severity=Severity.CRITICAL,
            verdict=Verdict.CONFIRMED_REACHABLE,
            title="Docker NAT bypasses active UFW deny on 16379/tcp",
            protocol="tcp",
            ip_version=6,
            bind_address="::",
            host_port=16379,
            owner="container:redis (redis:alpine)",
            packet_path="eth0 -> DNAT -> FORWARD",
            remediation=["-p [::1]:16379:6379/tcp"],
        ),
    ]
    monkeypatch.setattr("portdrift.cli.analyze_exposure", lambda **kwargs: mock_findings)

    result = runner.invoke(app, ["audit", "--jsonl"])
    assert result.exit_code == 1
    lines = [line for line in result.stdout.strip().splitlines() if line]
    assert len(lines) == 2

    parsed_0 = json.loads(lines[0])
    parsed_1 = json.loads(lines[1])
    assert parsed_0["integration"] == "portdrift"
    assert parsed_0["severity"] == "CRITICAL"
    assert parsed_0["ip_version"] == 4
    assert parsed_1["ip_version"] == 6


def test_rejects_both_json_and_jsonl_flags() -> None:
    result = runner.invoke(app, ["audit", "--json", "--jsonl"])
    assert result.exit_code != 0
