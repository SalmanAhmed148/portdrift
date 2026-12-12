import json
import os
import re
import subprocess
from pathlib import Path
from typing import Optional

from portdrift.models.schema import InterfaceRole, NetworkInterface

ALLOWED_BINARIES = frozenset({
    "ip",
    "ss",
    "ufw",
    "iptables-save",
    "ip6tables-save",
    "nft",
    "docker",
    "systemctl",
    "nginx",
})


def run_readonly_cmd(cmd: list[str], timeout: int = 5) -> str:
    """Execute an allowlisted read-only system command and return stdout."""
    if not cmd or cmd[0] not in ALLOWED_BINARIES:
        raise ValueError(f"Blocked non-allowlisted command: {cmd}")

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.stdout or ""
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
        return ""


def _classify_interface(name: str) -> InterfaceRole:
    lower = name.lower()
    if lower == "lo" or lower.startswith("lo:"):
        return InterfaceRole.LOOPBACK
    if lower.startswith(("tailscale", "wg", "tun", "tap", "zt", "utun")):
        return InterfaceRole.VPN
    if lower == "docker0" or lower.startswith(("br-", "veth", "virbr", "cni")):
        return InterfaceRole.DOCKER_BRIDGE
    return InterfaceRole.EXTERNAL


def collect_interfaces(raw_ip_json: Optional[str] = None) -> list[NetworkInterface]:
    """Parse `ip -j addr` (with plain-text fallback) into classified NetworkInterface objects."""
    raw = raw_ip_json if raw_ip_json is not None else run_readonly_cmd(["ip", "-j", "addr"])
    interfaces: list[NetworkInterface] = []

    if raw.strip().startswith("["):
        try:
            data = json.loads(raw)
            for item in data:
                ifname = item.get("ifname", "")
                if not ifname:
                    continue
                v4: list[str] = []
                v6: list[str] = []
                for addr_info in item.get("addr_info", []):
                    local_ip = addr_info.get("local")
                    family = addr_info.get("family")
                    if not local_ip:
                        continue
                    if family == "inet":
                        v4.append(local_ip)
                    elif family == "inet6" and not local_ip.startswith("fe80:"):
                        v6.append(local_ip)
                interfaces.append(
                    NetworkInterface(
                        name=ifname,
                        role=_classify_interface(ifname),
                        ipv4_addresses=v4,
                        ipv6_addresses=v6,
                    )
                )
            return interfaces
        except json.JSONDecodeError:
            pass

    # Fallback for legacy systems without `ip -j`
    fallback = raw if raw.strip() else run_readonly_cmd(["ip", "-o", "addr"])
    by_name: dict[str, NetworkInterface] = {}
    for line in fallback.splitlines():
        match = re.match(r"^\d+:\s+([^\s:]+)\s+(inet6?)\s+([^/\s]+)", line.strip())
        if not match:
            continue
        ifname, family, ip_addr = match.groups()
        iface = by_name.setdefault(
            ifname,
            NetworkInterface(name=ifname, role=_classify_interface(ifname)),
        )
        if family == "inet":
            iface.ipv4_addresses.append(ip_addr)
        elif family == "inet6" and not ip_addr.startswith("fe80:"):
            iface.ipv6_addresses.append(ip_addr)

    return list(by_name.values())


def collect_docker_daemon_flags(
    raw_docker_info: Optional[str] = None,
    daemon_json_path: str = "/etc/docker/daemon.json",
) -> dict:
    """Detect Docker firewall backend, userland-proxy setting, and raw-table bypass flags."""
    flags = {
        "docker_firewall_backend": "iptables",
        "userland_proxy_enabled": True,
        "raw_table_bypassed": False,
    }

    info_text = (
        raw_docker_info
        if raw_docker_info is not None
        else run_readonly_cmd(["docker", "info", "--format", "{{json .}}"])
    )
    if info_text.strip().startswith("{"):
        try:
            info = json.loads(info_text)
            fb = info.get("FirewallBackend")
            if isinstance(fb, dict) and fb.get("Driver"):
                flags["docker_firewall_backend"] = str(fb["Driver"]).lower()
            elif isinstance(fb, str) and fb:
                flags["docker_firewall_backend"] = fb.lower()
        except json.JSONDecodeError:
            pass

    daemon_file = Path(daemon_json_path)
    if daemon_file.is_file():
        try:
            cfg = json.loads(daemon_file.read_text(encoding="utf-8"))
            if cfg.get("iptables") is False and cfg.get("ip6tables") is False:
                flags["docker_firewall_backend"] = "none"
            if cfg.get("firewall-backend"):
                flags["docker_firewall_backend"] = str(cfg["firewall-backend"]).lower()
            if "userland-proxy" in cfg:
                flags["userland_proxy_enabled"] = bool(cfg["userland-proxy"])
            if cfg.get("allow-direct-routing") is True:
                flags["raw_table_bypassed"] = True
            default_opts = cfg.get("default-network-opts", {}).get("bridge", {})
            if default_opts.get("com.docker.network.bridge.trusted_host_interfaces"):
                flags["raw_table_bypassed"] = True
        except (OSError, json.JSONDecodeError):
            pass

    if os.environ.get("DOCKER_INSECURE_NO_IPTABLES_RAW") == "1":
        flags["raw_table_bypassed"] = True
    else:
        svc_env = run_readonly_cmd(["systemctl",
    "nginx", "show", "docker", "--property=Environment"])
        if "DOCKER_INSECURE_NO_IPTABLES_RAW=1" in svc_env:
            flags["raw_table_bypassed"] = True

    return flags
