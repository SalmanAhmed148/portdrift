import json
import pytest

from portdrift.collectors.docker_net import (
    collect_docker_containers,
    merge_exposure_candidates,
)
from portdrift.collectors.firewall import collect_firewall
from portdrift.collectors.sockets import collect_sockets
from portdrift.collectors.system import collect_interfaces, run_readonly_cmd
from portdrift.engine.correlator import analyze_exposure
from portdrift.engine.intent import IntentPolicy
from portdrift.models.schema import Severity, Verdict

SAMPLE_IP_JSON = json.dumps([
    {
        "ifname": "lo",
        "addr_info": [{"family": "inet", "local": "127.0.0.1"}],
    },
    {
        "ifname": "eth0",
        "addr_info": [
            {"family": "inet", "local": "203.0.113.10"},
            {"family": "inet6", "local": "2001:db8::10"},
        ],
    },
    {
        "ifname": "docker0",
        "addr_info": [{"family": "inet", "local": "172.17.0.1"}],
    },
])

SAMPLE_IP_WITH_VPN_JSON = json.dumps([
    {
        "ifname": "lo",
        "addr_info": [{"family": "inet", "local": "127.0.0.1"}],
    },
    {
        "ifname": "eth0",
        "addr_info": [{"family": "inet", "local": "203.0.113.10"}],
    },
    {
        "ifname": "tailscale0",
        "addr_info": [{"family": "inet", "local": "100.88.12.4"}],
    },
])

UFW_ACTIVE_DENY = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
443/tcp                    ALLOW IN    Anywhere
"""

IPTABLES_NAT_ONLY = """*raw
:PREROUTING ACCEPT [0:0]
-A PREROUTING -d 172.17.0.2/32 ! -i docker0 -j DROP
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m tcp --dport 11434 -j DNAT --to-destination 172.17.0.2:11434
COMMIT
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -j RETURN
COMMIT
"""

IPTABLES_WITH_WORKING_DOCKER_USER = """*raw
:PREROUTING ACCEPT [0:0]
-A PREROUTING -d 172.17.0.2/32 ! -i docker0 -j DROP
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m tcp --dport 11434 -j DNAT --to-destination 172.17.0.2:11434
COMMIT
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 11434 -j DROP
-A DOCKER-USER -j RETURN
COMMIT
"""

IP6TABLES_UNPROTECTED = """*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m tcp --dport 11434 -j DNAT --to-destination [fd00::2]:11434
COMMIT
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -j RETURN
COMMIT
"""

SS_OLLAMA_DUAL_STACK = """tcp   LISTEN 0      4096         0.0.0.0:11434      0.0.0.0:*    users:(("docker-proxy",pid=4120,fd=4))
tcp   LISTEN 0      4096            [::]:11434         [::]:*    users:(("docker-proxy",pid=4125,fd=4))
tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=912,fd=3))
"""

DOCKER_INSPECT_OLLAMA = json.dumps([
    {
        "Id": "abc123def456",
        "Name": "/ollama-prod",
        "Config": {"Image": "ollama/ollama:latest"},
        "NetworkSettings": {
            "Networks": {"bridge": {"IPAddress": "172.17.0.2"}},
            "Ports": {
                "11434/tcp": [
                    {"HostIp": "0.0.0.0", "HostPort": "11434"},
                    {"HostIp": "::", "HostPort": "11434"},
                ]
            },
        },
    }
])


def test_detects_docker_ufw_bypass_and_escalates_critical() -> None:
    ifaces = collect_interfaces(raw_ip_json=SAMPLE_IP_JSON)
    socks = collect_sockets(raw_ss_output=SS_OLLAMA_DUAL_STACK)
    fw = collect_firewall(
        raw_ufw=UFW_ACTIVE_DENY,
        raw_iptables=IPTABLES_NAT_ONLY,
        raw_ip6tables=IP6TABLES_UNPROTECTED,
        raw_docker_info='{"FirewallBackend":{"Driver":"iptables"}}',
        daemon_json_path="/nonexistent/daemon.json",
    )
    containers = collect_docker_containers(raw_inspect_json=DOCKER_INSPECT_OLLAMA)
    candidates = merge_exposure_candidates(socks, fw, containers)

    findings = analyze_exposure(candidates, fw, ifaces)
    assert len(findings) == 2
    assert all(f.rule_id == "DRIFT-001" for f in findings)
    assert all(f.severity == Severity.CRITICAL for f in findings)
    assert all(f.verdict == Verdict.EXTERNALLY_REACHABLE for f in findings)
    assert any("--ctorigdstport 11434 -j DROP" in r for r in findings[0].remediation)


def test_working_docker_user_rule_blocks_ipv4_but_catches_ipv6_leak() -> None:
    ifaces = collect_interfaces(raw_ip_json=SAMPLE_IP_JSON)
    socks = collect_sockets(raw_ss_output=SS_OLLAMA_DUAL_STACK)
    fw = collect_firewall(
        raw_ufw=UFW_ACTIVE_DENY,
        raw_iptables=IPTABLES_WITH_WORKING_DOCKER_USER,
        raw_ip6tables=IP6TABLES_UNPROTECTED,
        raw_docker_info='{"FirewallBackend":{"Driver":"iptables"}}',
        daemon_json_path="/nonexistent/daemon.json",
    )
    containers = collect_docker_containers(raw_inspect_json=DOCKER_INSPECT_OLLAMA)
    candidates = merge_exposure_candidates(socks, fw, containers)

    findings = analyze_exposure(candidates, fw, ifaces)
    assert len(findings) == 1
    assert findings[0].ip_version == 6
    assert "ip6tables -I DOCKER-USER 1" in findings[0].remediation[-1]


def test_userland_proxy_disabled_still_detected_via_nat_dnat() -> None:
    ss_no_proxy = 'tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=912,fd=3))\n'
    ifaces = collect_interfaces(raw_ip_json=SAMPLE_IP_JSON)
    socks = collect_sockets(raw_ss_output=ss_no_proxy)
    fw = collect_firewall(
        raw_ufw=UFW_ACTIVE_DENY,
        raw_iptables=IPTABLES_NAT_ONLY,
        raw_ip6tables="",
        raw_docker_info='{"FirewallBackend":{"Driver":"iptables"}}',
        daemon_json_path="/nonexistent/daemon.json",
    )
    containers = collect_docker_containers(raw_inspect_json=DOCKER_INSPECT_OLLAMA)
    candidates = merge_exposure_candidates(socks, fw, containers)

    findings = analyze_exposure(candidates, fw, ifaces)
    v4_findings = [f for f in findings if f.ip_version == 4]
    assert len(v4_findings) == 1
    assert v4_findings[0].host_port == 11434
    assert v4_findings[0].severity == Severity.CRITICAL


def test_vpn_interface_suggests_tailscale_ip_binding() -> None:
    ifaces = collect_interfaces(raw_ip_json=SAMPLE_IP_WITH_VPN_JSON)
    socks = collect_sockets(raw_ss_output=SS_OLLAMA_DUAL_STACK)
    fw = collect_firewall(
        raw_ufw=UFW_ACTIVE_DENY,
        raw_iptables=IPTABLES_NAT_ONLY,
        raw_ip6tables="",
        raw_docker_info='{"FirewallBackend":{"Driver":"iptables"}}',
        daemon_json_path="/nonexistent/daemon.json",
    )
    containers = collect_docker_containers(raw_inspect_json=DOCKER_INSPECT_OLLAMA)
    candidates = merge_exposure_candidates(socks, fw, containers)

    findings = analyze_exposure(candidates, fw, ifaces)
    v4_finding = next(f for f in findings if f.ip_version == 4)
    assert any("100.88.12.4:11434:11434" in r for r in v4_finding.remediation)


def test_intent_policy_flags_undeclared_port_and_process_mismatch() -> None:
    ss_web = (
        'tcp   LISTEN 0      511          0.0.0.0:443        0.0.0.0:*    users:(("python3",pid=2200,fd=5))\n'
        'tcp   LISTEN 0      511          0.0.0.0:8080       0.0.0.0:*    users:(("node",pid=2205,fd=6))\n'
    )
    ifaces = collect_interfaces(raw_ip_json=SAMPLE_IP_JSON)
    socks = collect_sockets(raw_ss_output=ss_web)
    fw = collect_firewall(
        raw_ufw="Status: inactive\n",
        raw_iptables="",
        raw_ip6tables="",
        raw_docker_info="",
        daemon_json_path="/nonexistent/daemon.json",
    )
    policy = IntentPolicy.model_validate({
        "allowed_public_ports": [{"port": 443, "proto": "tcp", "process": "nginx"}],
        "internal_only_ports": [8080],
    })

    findings = analyze_exposure(socks, fw, ifaces, intent=policy)
    rule_ids = {f.rule_id for f in findings}
    assert "DRIFT-INTENT-PROC" in rule_ids
    assert "DRIFT-INTENT" in rule_ids


def test_readonly_command_allowlist_blocks_mutating_commands() -> None:
    with pytest.raises(ValueError, match="Blocked non-allowlisted command"):
        run_readonly_cmd(["iptables", "-I", "DOCKER-USER", "1", "-j", "DROP"])


def test_ignores_unplugged_external_nic_and_matches_container_port_signature() -> None:
    ip_with_unplugged_nic = json.dumps([
        {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
        {"ifname": "enp0s31f6", "addr_info": []},
        {"ifname": "wlp2s0", "addr_info": [{"family": "inet", "local": "192.168.1.12"}]},
    ])
    ss_nonstandard_redis = 'tcp   LISTEN 0      4096         0.0.0.0:16379      0.0.0.0:*    users:(("docker-proxy",pid=5100,fd=4))\n'
    iptables_nonstandard = """*raw
:PREROUTING ACCEPT [0:0]
-A PREROUTING -d 172.17.0.2/32 ! -i docker0 -j DROP
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m tcp --dport 16379 -j DNAT --to-destination 172.17.0.2:6379
COMMIT
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -j RETURN
COMMIT
"""
    docker_nonstandard = json.dumps([
        {
            "Id": "def789abc123",
            "Name": "/redis-highport",
            "Config": {"Image": "redis:alpine"},
            "NetworkSettings": {
                "Networks": {"bridge": {"IPAddress": "172.17.0.2"}},
                "Ports": {"6379/tcp": [{"HostIp": "0.0.0.0", "HostPort": "16379"}]},
            },
        }
    ])

    ifaces = collect_interfaces(raw_ip_json=ip_with_unplugged_nic)
    socks = collect_sockets(raw_ss_output=ss_nonstandard_redis)
    fw = collect_firewall(
        raw_ufw=UFW_ACTIVE_DENY,
        raw_iptables=iptables_nonstandard,
        raw_ip6tables="",
        raw_docker_info='{"FirewallBackend":{"Driver":"iptables"}}',
        daemon_json_path="/nonexistent/daemon.json",
    )
    containers = collect_docker_containers(raw_inspect_json=docker_nonstandard)
    candidates = merge_exposure_candidates(socks, fw, containers)

    findings = analyze_exposure(candidates, fw, ifaces)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert any("-i wlp2s0" in r for r in findings[0].remediation)
    assert not any("enp0s31f6" in r for r in findings[0].remediation)


def test_detects_missing_raw_table_drop_protection() -> None:
    iptables_no_raw_drop = """*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m tcp --dport 11434 -j DNAT --to-destination 172.17.0.2:11434
COMMIT
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 11434 -j DROP
-A DOCKER-USER -j RETURN
COMMIT
"""
    ifaces = collect_interfaces(raw_ip_json=SAMPLE_IP_JSON)
    socks = collect_sockets(raw_ss_output=SS_OLLAMA_DUAL_STACK)
    fw = collect_firewall(
        raw_ufw=UFW_ACTIVE_DENY,
        raw_iptables=iptables_no_raw_drop,
        raw_ip6tables="",
        raw_docker_info='{"FirewallBackend":{"Driver":"iptables"}}',
        daemon_json_path="/nonexistent/daemon.json",
    )
    containers = collect_docker_containers(raw_inspect_json=DOCKER_INSPECT_OLLAMA)
    candidates = merge_exposure_candidates(socks, fw, containers)

    findings = analyze_exposure(candidates, fw, ifaces)
    assert any(f.rule_id == "DRIFT-003" for f in findings)
