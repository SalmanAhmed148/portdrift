import re
from typing import Optional

from portdrift.collectors.system import collect_docker_daemon_flags, run_readonly_cmd
from portdrift.models.schema import FirewallSnapshot

DNAT_RE = re.compile(
    r"-A PREROUTING\b.*?-p\s+(tcp|udp)\b.*?(?:--dport\s+(\d+)).*?-j DNAT\s+--to-destination\s+([^\s:]+):(\d+)"
)


def _parse_ufw(raw_ufw: str) -> tuple[bool, str, list[str]]:
    active = False
    default_in = "unknown"
    allowed: list[str] = []

    for line in raw_ufw.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("status:"):
            active = "active" in stripped.lower() and "inactive" not in stripped.lower()
        elif stripped.lower().startswith("default:"):
            match = re.search(r"(\w+)\s+\(incoming\)", stripped, re.IGNORECASE)
            if match:
                default_in = match.group(1).lower()
        elif "ALLOW IN" in stripped:
            port_token = stripped.split()[0].lower()
            allowed.append(port_token)

    return active, default_in, allowed


def _parse_iptables_save(raw_rules: str) -> tuple[list[dict], list[str], bool]:
    """Extract PREROUTING DNAT rules, DOCKER-USER rules, and raw-table status."""
    current_table = ""
    dnat_rules: list[dict] = []
    docker_user_rules: list[str] = []
    has_raw_docker_drop = False

    for line in raw_rules.splitlines():
        stripped = line.strip()
        if stripped.startswith("*"):
            current_table = stripped[1:]
            continue

        if current_table == "nat" and stripped.startswith("-A PREROUTING") and "-j DNAT" in stripped:
            m = DNAT_RE.search(stripped)
            if m:
                proto, host_port, dest_ip, dest_port = m.groups()
                bind_ip = "0.0.0.0"
                dst_match = re.search(r"-d\s+([0-9a-fA-F.:]+)(?:/\d+)?", stripped)
                if dst_match:
                    bind_ip = dst_match.group(1)
                dnat_rules.append({
                    "protocol": proto.lower(),
                    "bind_address": bind_ip,
                    "host_port": int(host_port),
                    "container_ip": dest_ip,
                    "container_port": int(dest_port),
                    "raw_rule": stripped,
                })

        elif current_table == "filter" and stripped.startswith("-A DOCKER-USER"):
            docker_user_rules.append(stripped)

        elif current_table == "raw" and stripped.startswith("-A PREROUTING") and "-j DROP" in stripped:
            has_raw_docker_drop = True

    return dnat_rules, docker_user_rules, has_raw_docker_drop


def collect_firewall(
    raw_ufw: Optional[str] = None,
    raw_iptables: Optional[str] = None,
    raw_ip6tables: Optional[str] = None,
    raw_docker_info: Optional[str] = None,
    daemon_json_path: str = "/etc/docker/daemon.json",
) -> FirewallSnapshot:
    """Gather UFW policy and kernel iptables/ip6tables NAT & filter state."""
    ufw_text = raw_ufw if raw_ufw is not None else run_readonly_cmd(["ufw", "status", "verbose"])
    v4_text = raw_iptables if raw_iptables is not None else run_readonly_cmd(["iptables-save"])
    v6_text = raw_ip6tables if raw_ip6tables is not None else run_readonly_cmd(["ip6tables-save"])

    ufw_active, ufw_default_in, ufw_allowed = _parse_ufw(ufw_text)
    dnat_v4, docker_user_v4, has_raw_drop = _parse_iptables_save(v4_text)
    dnat_v6, docker_user_v6, _ = _parse_iptables_save(v6_text)

    for entry in dnat_v4:
        entry["ip_version"] = 4
    for entry in dnat_v6:
        entry["ip_version"] = 6

    daemon_flags = collect_docker_daemon_flags(
        raw_docker_info=raw_docker_info,
        daemon_json_path=daemon_json_path,
    )

    # Flag raw table bypass if daemon flags disable it OR if DNAT rules exist without raw drop rules
    raw_bypassed = daemon_flags["raw_table_bypassed"] or (bool(dnat_v4) and not has_raw_drop)

    return FirewallSnapshot(
        ufw_active=ufw_active,
        ufw_default_incoming=ufw_default_in,
        ufw_allowed_ports=ufw_allowed,
        docker_firewall_backend=daemon_flags["docker_firewall_backend"],
        userland_proxy_enabled=daemon_flags["userland_proxy_enabled"],
        raw_table_bypassed=raw_bypassed,
        nat_dnat_rules=dnat_v4 + dnat_v6,
        docker_user_rules_v4=docker_user_v4,
        docker_user_rules_v6=docker_user_v6,
    )