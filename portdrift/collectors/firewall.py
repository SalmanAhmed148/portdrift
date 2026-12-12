import re
from typing import Optional

from portdrift.collectors.nftables import collect_nftables
from portdrift.collectors.system import collect_docker_daemon_flags, run_readonly_cmd
from portdrift.models.schema import FirewallSnapshot, NatDnatRule


def _parse_ufw_status(raw_ufw: str) -> tuple[bool, str, list[str]]:
    active = False
    default_in = "unknown"
    allowed: list[str] = []

    for line in raw_ufw.splitlines():
        stripped = line.strip()
        if stripped.startswith("Status:"):
            active = "active" in stripped.lower() and "inactive" not in stripped.lower()
        elif stripped.startswith("Default:"):
            match = re.search(r"Default:\s*(\w+)\s*\(incoming\)", stripped, re.IGNORECASE)
            if match:
                default_in = match.group(1).lower()
        elif "ALLOW IN" in stripped or re.search(r"\bALLOW\b", stripped):
            parts = stripped.split()
            if parts:
                target = parts[0].lower()
                if re.match(r"^\d+(?:/(?:tcp|udp))?$", target):
                    allowed.append(target)

    return active, default_in, allowed


def _parse_iptables_save(raw_save: str, ip_version: int) -> tuple[list[str], list[str], list[NatDnatRule]]:
    current_table = ""
    raw_drops: list[str] = []
    docker_user_rules: list[str] = []
    dnat_rules: list[NatDnatRule] = []

    for line in raw_save.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("*"):
            current_table = stripped[1:].strip()
            continue

        if current_table == "raw" and stripped.startswith("-A PREROUTING") and "-j DROP" in stripped:
            raw_drops.append(stripped)

        if current_table == "filter" and stripped.startswith("-A DOCKER-USER"):
            docker_user_rules.append(stripped)

        if current_table == "nat" and stripped.startswith("-A PREROUTING") and "--to-destination" in stripped:
            proto_m = re.search(r"-p\s+(tcp|udp)\b", stripped)
            dport_m = re.search(r"--dport\s+(\d+)", stripped)
            in_if_m = re.search(r"-i\s+([^\s]+)", stripped)
            dst_m = re.search(r"-d\s+([^\s/]+)", stripped)
            to_m = re.search(
                r"--to-destination\s+\[?([0-9a-fA-F:.]+)\]?:(\d+)",
                stripped,
            )
            if dport_m and to_m:
                dnat_rules.append(
                    NatDnatRule(
                        protocol=(proto_m.group(1).lower() if proto_m else "tcp"),
                        ip_version=ip_version,
                        in_interface=(in_if_m.group(1) if in_if_m else None),
                        dst_ip=(dst_m.group(1) if dst_m else None),
                        host_port=int(dport_m.group(1)),
                        target_ip=to_m.group(1),
                        target_port=int(to_m.group(2)),
                    )
                )

    return raw_drops, docker_user_rules, dnat_rules


def collect_firewall(
    raw_ufw: Optional[str] = None,
    raw_iptables: Optional[str] = None,
    raw_ip6tables: Optional[str] = None,
    raw_docker_info: Optional[str] = None,
    daemon_json_path: str = "/etc/docker/daemon.json",
    raw_nft_json: Optional[str] = None,
) -> FirewallSnapshot:
    """Collect UFW policy, iptables/ip6tables NAT & DOCKER-USER rules, nftables rules, and Docker flags."""
    ufw_text = raw_ufw if raw_ufw is not None else run_readonly_cmd(["ufw", "status", "verbose"])
    ipt4_text = raw_iptables if raw_iptables is not None else run_readonly_cmd(["iptables-save"])
    ipt6_text = raw_ip6tables if raw_ip6tables is not None else run_readonly_cmd(["ip6tables-save"])

    ufw_active, default_in, allowed = _parse_ufw_status(ufw_text)
    raw4, du4, dnat4 = _parse_iptables_save(ipt4_text, ip_version=4)
    raw6, du6, dnat6 = _parse_iptables_save(ipt6_text, ip_version=6)

    effective_nft = raw_nft_json if raw_nft_json is not None else ("" if raw_iptables is not None else None)
    nft_drops, nft_dnats = collect_nftables(raw_nft_json=effective_nft)

    flags = collect_docker_daemon_flags(
        raw_docker_info=raw_docker_info,
        daemon_json_path=daemon_json_path,
    )

    raw_bypassed = flags["raw_table_bypassed"]
    if flags["docker_firewall_backend"] == "iptables" and dnat4 and not raw4:
        raw_bypassed = True

    combined_dnat = dnat4 + dnat6
    existing_keys = {(r.protocol, r.ip_version, r.host_port, r.target_ip) for r in combined_dnat}
    for nd in nft_dnats:
        if (nd.protocol, nd.ip_version, nd.host_port, nd.target_ip) not in existing_keys:
            combined_dnat.append(nd)

    return FirewallSnapshot(
        ufw_active=ufw_active,
        ufw_default_incoming=default_in,
        ufw_allowed_ports=allowed,
        docker_firewall_backend=flags["docker_firewall_backend"],
        userland_proxy_enabled=flags["userland_proxy_enabled"],
        raw_table_bypassed=raw_bypassed,
        raw_prerouting_drops_v4=raw4,
        raw_prerouting_drops_v6=raw6,
        docker_user_rules_v4=du4,
        docker_user_rules_v6=du6,
        nat_dnat_rules=combined_dnat,
        nft_forward_drop_rules=nft_drops,
        nft_dnat_rules=nft_dnats,
    )
