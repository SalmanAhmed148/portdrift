import json
from typing import Optional

from portdrift.collectors.system import run_readonly_cmd
from portdrift.models.schema import ExposureCandidate, FirewallSnapshot


def collect_docker_containers(raw_inspect_json: Optional[str] = None) -> list[dict]:
    """Return parsed `docker inspect` metadata for all running containers."""
    if raw_inspect_json is not None:
        raw = raw_inspect_json
    else:
        ids_raw = run_readonly_cmd(["docker", "ps", "-q"])
        container_ids = [cid.strip() for cid in ids_raw.splitlines() if cid.strip()]
        if not container_ids:
            return []
        raw = run_readonly_cmd(["docker", "inspect", *container_ids])

    if not raw.strip().startswith("["):
        return []

    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def _extract_container_ip(container: dict, ip_version: int) -> Optional[str]:
    networks = container.get("NetworkSettings", {}).get("Networks", {}) or {}
    for net_cfg in networks.values():
        if not isinstance(net_cfg, dict):
            continue
        if ip_version == 6:
            v6 = net_cfg.get("GlobalIPv6Address")
            if v6:
                return str(v6)
        else:
            v4 = net_cfg.get("IPAddress")
            if v4:
                return str(v4)
    return None


def merge_exposure_candidates(
    socket_candidates: list[ExposureCandidate],
    firewall: FirewallSnapshot,
    containers: list[dict],
) -> list[ExposureCandidate]:
    """Unify ss sockets, nat PREROUTING DNAT rules, and docker inspect bindings."""
    merged: dict[tuple[str, int, str, int], ExposureCandidate] = {}

    def _key(c: ExposureCandidate) -> tuple[str, int, str, int]:
        return (c.protocol, c.ip_version, c.bind_address, c.host_port)

    for sock in socket_candidates:
        merged[_key(sock)] = sock.model_copy(deep=True)

    for dnat in firewall.nat_dnat_rules:
        bind_addr = dnat.dst_ip or ("::" if dnat.ip_version == 6 else "0.0.0.0")
        cand = ExposureCandidate(
            protocol=dnat.protocol,
            ip_version=dnat.ip_version,
            bind_address=bind_addr,
            host_port=dnat.host_port,
            container_port=dnat.target_port,
            container_ip=dnat.target_ip,
            discovered_via=["nat_dnat"],
        )
        key = _key(cand)
        if key in merged:
            existing = merged[key]
            if "nat_dnat" not in existing.discovered_via:
                existing.discovered_via.append("nat_dnat")
            if not existing.container_port and cand.container_port:
                existing.container_port = cand.container_port
            if not existing.container_ip and cand.container_ip:
                existing.container_ip = cand.container_ip
        else:
            merged[key] = cand

    for container in containers:
        cname = str(container.get("Name", "")).lstrip("/") or container.get("Id", "unknown")[:12]
        image = str(container.get("Config", {}).get("Image", "unknown"))
        ports_map = container.get("NetworkSettings", {}).get("Ports", {}) or {}

        for port_proto, bindings in ports_map.items():
            if not bindings or "/" not in port_proto:
                continue
            c_port_str, proto_raw = port_proto.split("/", 1)
            if not c_port_str.isdigit():
                continue
            c_port = int(c_port_str)
            proto = proto_raw.lower()

            for binding in bindings:
                host_port_str = str(binding.get("HostPort", ""))
                if not host_port_str.isdigit():
                    continue
                host_port = int(host_port_str)
                host_ip = str(binding.get("HostIp") or "0.0.0.0")
                ip_ver = 6 if ":" in host_ip else 4
                c_ip = _extract_container_ip(container, ip_ver)

                key = (proto, ip_ver, host_ip, host_port)
                if key in merged:
                    existing = merged[key]
                    existing.container_name = cname
                    existing.container_image = image
                    existing.container_port = c_port
                    if c_ip:
                        existing.container_ip = c_ip
                    if "docker_inspect" not in existing.discovered_via:
                        existing.discovered_via.append("docker_inspect")
                else:
                    merged[key] = ExposureCandidate(
                        protocol=proto,
                        ip_version=ip_ver,
                        bind_address=host_ip,
                        host_port=host_port,
                        container_name=cname,
                        container_image=image,
                        container_ip=c_ip,
                        container_port=c_port,
                        discovered_via=["docker_inspect"],
                    )

    return list(merged.values())
