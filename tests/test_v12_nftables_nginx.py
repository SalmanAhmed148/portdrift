import json

from portdrift.collectors.docker_net import (
    collect_docker_containers,
    merge_exposure_candidates,
)
from portdrift.collectors.firewall import collect_firewall
from portdrift.collectors.nginx import collect_nginx_routes
from portdrift.collectors.sockets import collect_sockets
from portdrift.collectors.system import collect_interfaces
from portdrift.engine.correlator import analyze_exposure
from portdrift.models.schema import Severity

SAMPLE_IP_JSON = json.dumps([
    {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
    {
        "ifname": "eth0",
        "addr_info": [
            {"family": "inet", "local": "203.0.113.10"},
            {"family": "inet6", "local": "2001:db8::10"},
        ],
    },
])

UFW_ACTIVE_DENY = """Status: active
Default: deny (incoming), allow (outgoing), deny (routed)
"""

NFT_DOCKER_BRIDGES_ONLY = json.dumps({
    "nftables": [
        {"table": {"family": "ip", "name": "docker-bridges"}},
        {
            "chain": {
                "family": "ip",
                "table": "docker-bridges",
                "name": "nat-prerouting",
                "type": "nat",
                "hook": "prerouting",
                "prio": -100,
            }
        },
        {
            "rule": {
                "family": "ip",
                "table": "docker-bridges",
                "chain": "nat-prerouting",
                "expr": [
                    {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 11434}},
                    {"dnat": {"addr": "172.17.0.2", "port": 11434}},
                ],
            }
        },
    ]
})

NFT_WITH_INET_FORWARD_GUARD = json.dumps({
    "nftables": [
        {"table": {"family": "ip", "name": "docker-bridges"}},
        {"table": {"family": "inet", "name": "portdrift-guard"}},
        {
            "chain": {
                "family": "inet",
                "table": "portdrift-guard",
                "name": "forward",
                "type": "filter",
                "hook": "forward",
                "prio": -1,
                "policy": "accept",
            }
        },
        {
            "rule": {
                "family": "inet",
                "table": "portdrift-guard",
                "chain": "forward",
                "expr": [
                    {"match": {"left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
                    {"match": {"left": {"meta": {"key": "l4proto"}}, "right": "tcp"}},
                    {"match": {"left": {"ct": {"key": "proto-dst", "dir": "original"}}, "right": 11434}},
                    {"drop": None},
                ],
            }
        },
    ]
})

DOCKER_OLLAMA_V4 = json.dumps([
    {
        "Id": "abc123def456",
        "Name": "/ollama-nft",
        "Config": {"Image": "ollama/ollama:latest"},
        "NetworkSettings": {
            "Networks": {"bridge": {"IPAddress": "172.17.0.2"}},
            "Ports": {"11434/tcp": [{"HostIp": "0.0.0.0", "HostPort": "11434"}]},
        },
    }
])

SAMPLE_NGINX_T = """
# configuration file /etc/nginx/sites-enabled/default:
server {
    listen 443 ssl;
    server_name api.example.com;

    location / {
        proxy_pass http://127.0.0.1:4000;
    }

    location /metrics {
        proxy_pass http://127.0.0.1:9090;
    }

    location /ollama/ {
        proxy_pass http://127.0.0.1:11434/;
    }

    location /admin {
        auth_basic "Admin Area";
        auth_basic_user_file /etc/nginx/.htpasswd;
        proxy_pass http://127.0.0.1:8080;
    }

    location /internal-status {
        allow 10.0.0.0/8;
        deny all;
        proxy_pass http://127.0.0.1:9200;
    }
}

server {
    listen 127.0.0.1:8888;
    server_name localhost;

    location /metrics {
        proxy_pass http://127.0.0.1:9090;
    }
}
"""


def test_nftables_backend_detects_bypass_and_suggests_nft_guard() -> None:
    ifaces = collect_interfaces(raw_ip_json=SAMPLE_IP_JSON)
    socks = collect_sockets(raw_ss_output="")
    fw = collect_firewall(
        raw_ufw=UFW_ACTIVE_DENY,
        raw_iptables="",
        raw_ip6tables="",
        raw_docker_info='{"FirewallBackend":{"Driver":"nftables"}}',
        daemon_json_path="/nonexistent/daemon.json",
        raw_nft_json=NFT_DOCKER_BRIDGES_ONLY,
    )
    containers = collect_docker_containers(raw_inspect_json=DOCKER_OLLAMA_V4)
    candidates = merge_exposure_candidates(socks, fw, containers)

    findings = analyze_exposure(candidates, fw, ifaces)
    assert len(findings) == 1
    assert findings[0].rule_id == "DRIFT-001"
    assert findings[0].severity == Severity.CRITICAL
    assert any("nft add table inet portdrift-guard" in r for r in findings[0].remediation)


def test_nftables_inet_forward_drop_rule_blocks_exposure() -> None:
    ifaces = collect_interfaces(raw_ip_json=SAMPLE_IP_JSON)
    socks = collect_sockets(raw_ss_output="")
    fw = collect_firewall(
        raw_ufw=UFW_ACTIVE_DENY,
        raw_iptables="",
        raw_ip6tables="",
        raw_docker_info='{"FirewallBackend":{"Driver":"nftables"}}',
        daemon_json_path="/nonexistent/daemon.json",
        raw_nft_json=NFT_WITH_INET_FORWARD_GUARD,
    )
    containers = collect_docker_containers(raw_inspect_json=DOCKER_OLLAMA_V4)
    candidates = merge_exposure_candidates(socks, fw, containers)

    findings = analyze_exposure(candidates, fw, ifaces)
    assert len(findings) == 0


def test_nginx_route_drift_catches_unauthenticated_metrics_and_ollama() -> None:
    ifaces = collect_interfaces(raw_ip_json=SAMPLE_IP_JSON)
    fw = collect_firewall(
        raw_ufw=UFW_ACTIVE_DENY,
        raw_iptables="",
        raw_ip6tables="",
        raw_docker_info="",
        daemon_json_path="/nonexistent/daemon.json",
    )
    routes = collect_nginx_routes(raw_nginx_dump=SAMPLE_NGINX_T)
    assert len(routes) == 2

    findings = analyze_exposure([], fw, ifaces, nginx_routes=routes)
    assert len(findings) == 2
    assert all(f.rule_id == "DRIFT-004" for f in findings)

    by_title = {f.title: f for f in findings}
    ollama_finding = next(f for t, f in by_title.items() if "/ollama/" in t)
    metrics_finding = next(f for t, f in by_title.items() if "/metrics" in t)

    assert ollama_finding.severity == Severity.CRITICAL
    assert metrics_finding.severity == Severity.HIGH


def test_nftables_ip4_guard_still_catches_ipv6_leak_and_port_sets() -> None:
    nft_dual_stack_with_ip4_set_guard = json.dumps({
        "nftables": [
            {"table": {"family": "ip", "name": "docker-bridges"}},
            {"table": {"family": "ip6", "name": "docker-bridges"}},
            {
                "chain": {
                    "family": "ip6",
                    "table": "docker-bridges",
                    "name": "nat-prerouting",
                    "type": "nat",
                    "hook": "prerouting",
                    "prio": -100,
                }
            },
            {
                "rule": {
                    "family": "ip6",
                    "table": "docker-bridges",
                    "chain": "nat-prerouting",
                    "expr": [
                        {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 11434}},
                        {"dnat": {"addr": "fd00::2", "port": 11434}},
                    ],
                }
            },
            {"table": {"family": "ip", "name": "portdrift-guard"}},
            {
                "chain": {
                    "family": "ip",
                    "table": "portdrift-guard",
                    "name": "forward",
                    "type": "filter",
                    "hook": "forward",
                    "prio": -1,
                    "policy": "accept",
                }
            },
            {
                "rule": {
                    "family": "ip",
                    "table": "portdrift-guard",
                    "chain": "forward",
                    "expr": [
                        {"match": {"left": {"ct": {"key": "state"}}, "right": {"set": ["established", "related"]}}},
                        {"drop": None},
                    ],
                }
            },
            {
                "rule": {
                    "family": "ip",
                    "table": "portdrift-guard",
                    "chain": "forward",
                    "expr": [
                        {"match": {"left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
                        {"match": {"left": {"meta": {"key": "l4proto"}}, "right": "tcp"}},
                        {"match": {"left": {"ct": {"key": "proto-dst", "dir": "original"}}, "right": {"set": [8080, 11434]}}},
                        {"drop": None},
                    ],
                }
            },
        ]
    })

    docker_dual_stack = json.dumps([
        {
            "Id": "abc123def456",
            "Name": "/ollama-dual",
            "Config": {"Image": "ollama/ollama:latest"},
            "NetworkSettings": {
                "Networks": {"bridge": {"IPAddress": "172.17.0.2", "GlobalIPv6Address": "fd00::2"}},
                "Ports": {
                    "11434/tcp": [
                        {"HostIp": "0.0.0.0", "HostPort": "11434"},
                        {"HostIp": "::", "HostPort": "11434"},
                    ]
                },
            },
        }
    ])

    ifaces = collect_interfaces(raw_ip_json=SAMPLE_IP_JSON)
    socks = collect_sockets(raw_ss_output="")
    fw = collect_firewall(
        raw_ufw=UFW_ACTIVE_DENY,
        raw_iptables="",
        raw_ip6tables="",
        raw_docker_info='{"FirewallBackend":{"Driver":"nftables"}}',
        daemon_json_path="/nonexistent/daemon.json",
        raw_nft_json=nft_dual_stack_with_ip4_set_guard,
    )
    containers = collect_docker_containers(raw_inspect_json=docker_dual_stack)
    candidates = merge_exposure_candidates(socks, fw, containers)

    findings = analyze_exposure(candidates, fw, ifaces)
    assert len(findings) == 1
    assert findings[0].ip_version == 6
    assert findings[0].rule_id == "DRIFT-001"


def test_nginx_auth_basic_off_override_and_ipv6_listener() -> None:
    nginx_override_conf = """
    server {
        listen [::]:443 ssl;
        server_name internal.example.com;
        auth_basic "Restricted";
        auth_basic_user_file /etc/nginx/.htpasswd;

        location / {
            proxy_pass http://127.0.0.1:4000;
        }

        location /mcp {
            auth_basic off;
            proxy_pass http://127.0.0.1:8000;
        }
    }
    """
    routes = collect_nginx_routes(raw_nginx_dump=nginx_override_conf)
    assert len(routes) == 1
    assert routes[0].location_uri == "/mcp"
    assert routes[0].ip_version == 6
    assert routes[0].bind_address == "::"


def test_cli_skip_nginx_flag_suppresses_nginx_findings(monkeypatch) -> None:
    from typer.testing import CliRunner
    from portdrift.cli import app
    from portdrift.models.schema import FirewallSnapshot, InterfaceRole, NetworkInterface

    monkeypatch.setattr(
        "portdrift.cli.collect_interfaces",
        lambda: [NetworkInterface(name="eth0", role=InterfaceRole.EXTERNAL, ipv4_addresses=["203.0.113.10"])],
    )
    monkeypatch.setattr("portdrift.cli.collect_sockets", lambda: [])
    monkeypatch.setattr("portdrift.cli.collect_firewall", lambda: FirewallSnapshot())
    monkeypatch.setattr("portdrift.cli.collect_docker_containers", lambda: [])
    monkeypatch.setattr(
        "portdrift.cli.collect_nginx_routes",
        lambda: (_ for _ in ()).throw(AssertionError("collect_nginx_routes should not be called with --skip-nginx")),
    )

    result = CliRunner().invoke(app, ["audit", "--skip-nginx", "--jsonl"])
    assert result.exit_code == 0
    assert result.stdout == ""
