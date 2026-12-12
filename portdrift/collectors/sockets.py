import re
from typing import Optional

from portdrift.collectors.system import run_readonly_cmd
from portdrift.models.schema import ExposureCandidate

PROCESS_RE = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')


def _split_addr_port(local_endpoint: str) -> tuple[str, int, int]:
    """Return (normalized_bind_ip, port, ip_version) from an ss Local Address:Port token."""
    idx = local_endpoint.rfind(":")
    if idx == -1:
        raise ValueError(f"Invalid endpoint: {local_endpoint}")

    raw_host = local_endpoint[:idx]
    port = int(local_endpoint[idx + 1 :])

    # Strip interface scope if present (e.g. 127.0.0.53%lo or [fe80::1%eth0])
    if "%" in raw_host:
        prefix, _, suffix = raw_host.partition("%")
        raw_host = f"{prefix}]" if suffix.endswith("]") else prefix

    if raw_host.startswith("[") and raw_host.endswith("]"):
        ipv6_addr = raw_host[1:-1]
        if ipv6_addr.startswith("::ffff:"):
            return ipv6_addr.replace("::ffff:", ""), port, 4
        return ipv6_addr, port, 6

    if raw_host == "*":
        return "0.0.0.0", port, 4

    return raw_host, port, 4


def collect_sockets(raw_ss_output: Optional[str] = None) -> list[ExposureCandidate]:
    """Parse `ss -tulpnH` into ExposureCandidate entries."""
    output = raw_ss_output if raw_ss_output is not None else run_readonly_cmd(["ss", "-tulpnH"])
    candidates: list[ExposureCandidate] = []

    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue

        proto = parts[0].lower()
        state = parts[1].upper()
        if proto not in ("tcp", "udp"):
            continue
        if proto == "tcp" and state != "LISTEN":
            continue

        try:
            bind_addr, port, ip_ver = _split_addr_port(parts[4])
        except ValueError:
            continue

        proc_name: Optional[str] = None
        pid: Optional[int] = None
        if len(parts) >= 7:
            proc_match = PROCESS_RE.search(" ".join(parts[6:]))
            if proc_match:
                proc_name = proc_match.group(1)
                pid = int(proc_match.group(2))

        candidates.append(
            ExposureCandidate(
                protocol=proto,
                ip_version=ip_ver,
                bind_address=bind_addr,
                host_port=port,
                process_name=proc_name,
                pid=pid,
                discovered_via=["ss"],
            )
        )

    return candidates