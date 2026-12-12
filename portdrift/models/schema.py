from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class InterfaceRole(str, Enum):
    LOOPBACK = "loopback"
    VPN = "vpn"
    DOCKER_BRIDGE = "docker_bridge"
    EXTERNAL = "external"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Verdict(str, Enum):
    CONFIRMED_REACHABLE = "CONFIRMED_REACHABLE"
    EXTERNALLY_REACHABLE = "EXTERNALLY_REACHABLE"
    BLOCKED_BY_HOST_FIREWALL = "BLOCKED_BY_HOST_FIREWALL"
    PROBE_INCONCLUSIVE = "PROBE_INCONCLUSIVE"


class NetworkInterface(BaseModel):
    name: str
    role: InterfaceRole
    ipv4_addresses: list[str] = Field(default_factory=list)
    ipv6_addresses: list[str] = Field(default_factory=list)


class SocketEntry(BaseModel):
    protocol: str
    ip_version: int
    bind_address: str
    port: int
    process_name: Optional[str] = None
    pid: Optional[int] = None


class NatDnatRule(BaseModel):
    protocol: str
    ip_version: int
    in_interface: Optional[str] = None
    dst_ip: Optional[str] = None
    host_port: int
    target_ip: str
    target_port: int


class FirewallSnapshot(BaseModel):
    ufw_active: bool = False
    ufw_default_incoming: str = "unknown"
    ufw_allowed_ports: list[str] = Field(default_factory=list)
    docker_firewall_backend: str = "iptables"
    userland_proxy_enabled: bool = True
    raw_table_bypassed: bool = False
    raw_prerouting_drops_v4: list[str] = Field(default_factory=list)
    raw_prerouting_drops_v6: list[str] = Field(default_factory=list)
    docker_user_rules_v4: list[str] = Field(default_factory=list)
    docker_user_rules_v6: list[str] = Field(default_factory=list)
    nat_dnat_rules: list[NatDnatRule] = Field(default_factory=list)
    nft_forward_drop_rules: list[dict] = Field(default_factory=list)
    nft_dnat_rules: list[NatDnatRule] = Field(default_factory=list)


class ContainerBinding(BaseModel):
    container_id: str
    container_name: str
    image: str
    protocol: str
    host_ip: str
    host_port: int
    container_port: int
    container_ip: Optional[str] = None


class ExposureCandidate(BaseModel):
    protocol: str
    ip_version: int
    bind_address: str
    host_port: int
    process_name: Optional[str] = None
    pid: Optional[int] = None
    container_name: Optional[str] = None
    container_image: Optional[str] = None
    container_ip: Optional[str] = None
    container_port: Optional[int] = None
    discovered_via: list[str] = Field(default_factory=list)


class NginxRouteExposure(BaseModel):
    server_name: str
    listen_port: int
    ip_version: int
    bind_address: str
    location_uri: str
    upstream_target: str
    upstream_port: Optional[int] = None
    reason: str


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
    remediation: list[str] = Field(default_factory=list)
