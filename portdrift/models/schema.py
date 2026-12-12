from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class InterfaceRole(str, Enum):
    LOOPBACK = "loopback"
    VPN = "vpn"
    DOCKER_BRIDGE = "docker_bridge"
    EXTERNAL = "external"


class Verdict(str, Enum):
    INTERNAL_ONLY = "INTERNAL_ONLY"
    VPN_ONLY = "VPN_ONLY"
    BLOCKED_BY_HOST_FIREWALL = "BLOCKED_BY_HOST_FIREWALL"
    EXTERNALLY_REACHABLE = "EXTERNALLY_REACHABLE"
    CONFIRMED_REACHABLE = "CONFIRMED_REACHABLE"
    PROBE_INCONCLUSIVE = "PROBE_INCONCLUSIVE"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class NetworkInterface(BaseModel):
    name: str
    role: InterfaceRole
    ipv4_addresses: list[str] = Field(default_factory=list)
    ipv6_addresses: list[str] = Field(default_factory=list)


class ExposureCandidate(BaseModel):
    protocol: str  # "tcp" | "udp"
    ip_version: int  # 4 | 6
    bind_address: str
    host_port: int
    container_port: Optional[int] = None
    container_ip: Optional[str] = None
    container_name: Optional[str] = None
    container_image: Optional[str] = None
    process_name: Optional[str] = None
    pid: Optional[int] = None
    discovered_via: list[str] = Field(default_factory=list)  # ["ss", "nat_dnat", "docker_inspect"]


class FirewallSnapshot(BaseModel):
    ufw_active: bool = False
    ufw_default_incoming: str = "unknown"  # "deny" | "reject" | "allow" | "unknown"
    ufw_allowed_ports: list[str] = Field(default_factory=list)  # e.g. ["22/tcp", "443/tcp"]
    docker_firewall_backend: str = "iptables"  # "iptables" | "nftables" | "none"
    userland_proxy_enabled: bool = True
    raw_table_bypassed: bool = False
    nat_dnat_rules: list[dict] = Field(default_factory=list)
    docker_user_rules_v4: list[str] = Field(default_factory=list)
    docker_user_rules_v6: list[str] = Field(default_factory=list)


class DriftFinding(BaseModel):
    rule_id: str
    severity: Severity
    verdict: Verdict
    title: str
    protocol: str
    ip_version: int
    bind_address: str
    host_port: int
    owner: str
    packet_path: str
    remediation: list[str]