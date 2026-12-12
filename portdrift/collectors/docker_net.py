import json
from typing import Optional

from portdrift.collectors.system import run_readonly_cmd
from portdrift.models.schema import ExposureCandidate, FirewallSnapshot


def collect_docker_containers(raw_inspect_json: Optional[str] = None) -> list[dict]:
    """Return parsed JSON list from `docker inspect` for all running containers."""
    if raw_inspect_json is not None:
        if not raw_inspect_json.strip():
            return []
        return json.loads(raw_inspect_json)

    ids_raw = run_readonly_cmd(["docker", "ps", "-q"])
    container_ids = [cid.strip() for cid in ids_raw.splitlines() if cid.strip()]
    if not container_ids:
        return []

    inspect_raw = run_readonly_cmd(["docker", "inspect", *container_ids])
    if not inspect_raw.strip().startswith("["):
        return []
    return json.loads(inspect_raw)


def _extract_container_ports(containers: list[dict]) -> list[ExposureCandidate]:
    results: list[ExposureCandidate] = []
    for c in containers:
        name = c.get("Name", "").lstrip("/") or c.get("Id", "")[:12]
        image = c.get("Config", {}).get("Image", "unknown")
        net_settings = c.get("NetworkSettings", {})
        ports_map = net_settings.get("Ports") or {}

        # Grab primary container bridge IP if available
        container_ip: Optional[str] = None
        for net_data in (net_settings.get("Networks") or {}).values():
            if net_data.get("IPAddress"):
                container_ip = net_data["IPAddress"]
                break

        for port_proto, bindings in ports_map.items():
            if not bindings:
                continue
            c_port_str, _, proto = port_proto.partition("/")
            c_port = int(c_port_str)
            proto = proto.lower()

            for b in bindings:
                host_ip = b.get("HostIp") or "0.0.0.0"
                host_port = int(b["HostPort"])
                ip_ver = 6 if ":" in host_ip else 4
                results.append(
                    ExposureCandidate(
                        protocol=proto,
                        ip_version=ip_ver,
                        bind_address=host_ip,
                        host_port=host_port,
                        container_port=c_port,
                        container_ip=container_ip,
                        container_name=name,
                        container_image=image,
                        discovered_via=["docker_inspect"],
                    )
                )
    return results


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
        cand = ExposureCandidate(
            protocol=dnat["protocol"],
            ip_version=dnat["ip_version"],
            bind_address=dnat["bind_address"],
            host_port=dnat["host_port"],
            container_port=dnat["container_port"],
            container_ip=dnat["container_ip"],
            discovered_via=["nat_dnat"],
        )
        k = _key(cand)
        if k in merged:
            existing = merged[k]
            existing.container_port = cand.container_port
            existing.container_ip = cand.container_ip
            if "nat_dnat" not in existing.discovered_via:
                existing.discovered_via.append("nat_dnat")
        else:
            merged[k] = cand

    for dc in _extract_container_ports(containers):
        k = _key(dc)
        if k in merged:
            existing = merged[k]
            existing.container_port = dc.container_port
            existing.container_ip = existing.container_ip or dc.container_ip
            existing.container_name = dc.container_name
            existing.container_image = dc.container_image
            if "docker_inspect" not in existing.discovered_via:
                existing.discovered_via.append("docker_inspect")
        else:
            merged[k] = dc

    return sorted(merged.values(), key=lambda x: (x.host_port, x.ip_version, x.protocol))