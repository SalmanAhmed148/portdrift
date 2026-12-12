import ipaddress
import re
import socket
from typing import Optional

from portdrift.engine.intent import IntentPolicy
from portdrift.engine.signatures import lookup_signature
from portdrift.models.schema import (
    DriftFinding,
    ExposureCandidate,
    FirewallSnapshot,
    InterfaceRole,
    NetworkInterface,
    NginxRouteExposure,
    Severity,
    Verdict,
)


def _classify_bind_address(
    bind_addr: str,
    ip_version: int,
    interfaces: list[NetworkInterface],
) -> tuple[str, Optional[NetworkInterface]]:
    """Classify a socket bind address into loopback, vpn, bridge, wildcard, or external_ip."""
    if bind_addr in ("0.0.0.0", "::", "*"):
        return "wildcard", None

    try:
        ip_obj = ipaddress.ip_address(bind_addr)
        if ip_obj.is_loopback:
            return "loopback", None
    except ValueError:
        pass

    for iface in interfaces:
        addrs = iface.ipv4_addresses if ip_version == 4 else iface.ipv6_addresses
        if bind_addr in addrs:
            if iface.role == InterfaceRole.LOOPBACK:
                return "loopback", iface
            if iface.role == InterfaceRole.VPN:
                return "vpn", iface
            if iface.role == InterfaceRole.DOCKER_BRIDGE:
                return "bridge", iface
            return "external_ip", iface

    return "external_ip", None


def _is_docker_candidate(candidate: ExposureCandidate) -> bool:
    return bool(
        {"nat_dnat", "docker_inspect"}.intersection(candidate.discovered_via)
        or (candidate.process_name and "docker-proxy" in candidate.process_name)
    )


def _active_external_interfaces(
    external_ifaces: list[NetworkInterface],
    ip_version: int,
) -> list[NetworkInterface]:
    """Prefer external interfaces that actually have an assigned IPv4/IPv6 address."""
    with_ip = [
        i
        for i in external_ifaces
        if (i.ipv4_addresses if ip_version == 4 else i.ipv6_addresses)
    ]
    return with_ip if with_ip else external_ifaces


def _nftables_blocks_port(
    candidate: ExposureCandidate,
    firewall: FirewallSnapshot,
    external_ifaces: list[NetworkInterface],
) -> bool:
    """Check whether any non-Docker nftables forward filter base chain drops this traffic."""
    if not firewall.nft_forward_drop_rules:
        return False

    active_ext = _active_external_interfaces(external_ifaces, candidate.ip_version)
    ext_names = {i.name for i in active_ext}
    target_ports = {candidate.host_port}
    if candidate.container_port:
        target_ports.add(candidate.container_port)

    allowed_families = {"inet", "ip" if candidate.ip_version == 4 else "ip6"}

    for rule in firewall.nft_forward_drop_rules:
        if rule.get("family") not in allowed_families:
            continue
        protos = rule.get("protocols") or []
        if protos and candidate.protocol not in protos:
            continue
        iifnames = rule.get("iifnames") or []
        if iifnames and ext_names and not ext_names.intersection(iifnames):
            continue

        ct_ports = rule.get("ct_orig_dports") or []
        dports = rule.get("dports") or []
        if ct_ports:
            if candidate.host_port in ct_ports:
                return True
        elif dports:
            if target_ports.intersection(dports):
                return True
        else:
            return True

    return False


def _docker_user_blocks_port(
    candidate: ExposureCandidate,
    firewall: FirewallSnapshot,
    external_ifaces: list[NetworkInterface],
) -> bool:
    """Check whether DOCKER-USER (iptables) or an inet forward chain (nftables) drops ingress."""
    if firewall.docker_firewall_backend == "nftables":
        return _nftables_blocks_port(candidate, firewall, external_ifaces)

    if firewall.docker_firewall_backend != "iptables":
        return False

    rules = (
        firewall.docker_user_rules_v4
        if candidate.ip_version == 4
        else firewall.docker_user_rules_v6
    )
    if not rules:
        return False

    active_ext = _active_external_interfaces(external_ifaces, candidate.ip_version)
    ext_names = {i.name for i in active_ext}
    target_ports = {str(candidate.host_port)}
    if candidate.container_port:
        target_ports.add(str(candidate.container_port))

    for rule in rules:
        if "ESTABLISHED" in rule or "RELATED" in rule:
            continue
        if not ("-j DROP" in rule or "-j REJECT" in rule):
            continue

        proto_match = re.search(r"-p\s+(tcp|udp)\b", rule)
        if proto_match and proto_match.group(1).lower() != candidate.protocol:
            continue

        in_iface_match = re.search(r"(?:!\s*)?-i\s+([^\s]+)", rule)
        if in_iface_match:
            token = in_iface_match.group(0)
            iface_val = in_iface_match.group(1)
            if token.startswith("!"):
                if iface_val in ext_names:
                    continue
            else:
                if ext_names and iface_val not in ext_names:
                    continue

        orig_port = re.search(r"--ctorigdstport\s+(\d+)", rule)
        dport = re.search(r"--dport\s+(\d+)", rule)
        if orig_port:
            if orig_port.group(1) == str(candidate.host_port):
                return True
        elif dport:
            if dport.group(1) in target_ports:
                return True
        else:
            return True

    return False


def _ufw_blocks_host_port(candidate: ExposureCandidate, firewall: FirewallSnapshot) -> bool:
    """Check whether UFW blocks a native (non-Docker) listening socket."""
    if not firewall.ufw_active:
        return False
    if firewall.ufw_default_incoming not in ("deny", "reject"):
        return False

    port_proto = f"{candidate.host_port}/{candidate.protocol}"
    port_only = str(candidate.host_port)
    for allowed in firewall.ufw_allowed_ports:
        if allowed in (port_proto, port_only):
            return False
    return True


def _probe_local_external_bind(
    candidate: ExposureCandidate,
    target_iface: Optional[NetworkInterface],
    external_ifaces: list[NetworkInterface],
) -> Verdict:
    """Perform a non-destructive local TCP connect check against the host's own external IP."""
    if candidate.protocol != "tcp":
        return Verdict.EXTERNALLY_REACHABLE

    target_ip: Optional[str] = None
    if target_iface:
        addrs = (
            target_iface.ipv4_addresses
            if candidate.ip_version == 4
            else target_iface.ipv6_addresses
        )
        target_ip = addrs[0] if addrs else None
    else:
        for iface in _active_external_interfaces(external_ifaces, candidate.ip_version):
            addrs = (
                iface.ipv4_addresses
                if candidate.ip_version == 4
                else iface.ipv6_addresses
            )
            if addrs:
                target_ip = addrs[0]
                break

    if not target_ip:
        return Verdict.PROBE_INCONCLUSIVE

    family = socket.AF_INET6 if candidate.ip_version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.6)
            sock.connect((target_ip, candidate.host_port))
            return Verdict.CONFIRMED_REACHABLE
    except OSError:
        return Verdict.PROBE_INCONCLUSIVE


def _build_remediation(
    candidate: ExposureCandidate,
    firewall: FirewallSnapshot,
    external_ifaces: list[NetworkInterface],
    vpn_ifaces: list[NetworkInterface],
) -> list[str]:
    fixes: list[str] = []
    is_docker = _is_docker_candidate(candidate)
    c_port = candidate.container_port or candidate.host_port

    vpn_ip = next(
        (iface.ipv4_addresses[0] for iface in vpn_ifaces if iface.ipv4_addresses),
        None,
    )
    if vpn_ip and candidate.ip_version == 4:
        if is_docker:
            fixes.append(
                f"Bind to VPN interface only: -p {vpn_ip}:{candidate.host_port}:{c_port}/{candidate.protocol}"
            )
        else:
            fixes.append(
                f"Configure {candidate.process_name or 'service'} to bind to VPN IP {vpn_ip}:{candidate.host_port} instead of {candidate.bind_address}"
            )

    if is_docker:
        local_bind = "[::1]" if candidate.ip_version == 6 else "127.0.0.1"
        fixes.append(
            f"Restrict container port to loopback: -p {local_bind}:{candidate.host_port}:{c_port}/{candidate.protocol}"
        )
        active_ext = _active_external_interfaces(external_ifaces, candidate.ip_version)
        target_ifaces = active_ext if active_ext else [NetworkInterface(name="eth0", role=InterfaceRole.EXTERNAL)]

        if firewall.docker_firewall_backend == "iptables":
            ipt_bin = "ip6tables" if candidate.ip_version == 6 else "iptables"
            for iface in target_ifaces:
                fixes.append(
                    f"Or block external ingress on {iface.name}: sudo {ipt_bin} -I DOCKER-USER 1 -i {iface.name} -p {candidate.protocol} -m conntrack --ctorigdstport {candidate.host_port} -j DROP"
                )
        elif firewall.docker_firewall_backend == "nftables":
            for iface in target_ifaces:
                fixes.append(
                    f"Or block external ingress on {iface.name} via nftables: sudo nft add table inet portdrift-guard && sudo nft 'add chain inet portdrift-guard forward {{ type filter hook forward priority filter - 1; policy accept; }}' && sudo nft add rule inet portdrift-guard forward iifname \"{iface.name}\" meta l4proto {candidate.protocol} ct original proto-dst {candidate.host_port} drop"
                )
    else:
        if firewall.ufw_active:
            fixes.append(
                f"Bind {candidate.process_name or 'service'} to 127.0.0.1 or remove any UFW allow rule for {candidate.host_port}/{candidate.protocol}"
            )
        else:
            fixes.append(
                f"Bind {candidate.process_name or 'service'} to 127.0.0.1:{candidate.host_port} or enable UFW (`sudo ufw default deny incoming && sudo ufw allow 22/tcp && sudo ufw enable`)"
            )

    return fixes


def analyze_exposure(
    candidates: list[ExposureCandidate],
    firewall: FirewallSnapshot,
    interfaces: list[NetworkInterface],
    intent: Optional[IntentPolicy] = None,
    verify_bind: bool = False,
    nginx_routes: Optional[list[NginxRouteExposure]] = None,
) -> list[DriftFinding]:
    """Correlate sockets, NAT rules, containers, firewall policy, and Nginx routes into DriftFinding verdicts."""
    findings: list[DriftFinding] = []
    external_ifaces = [i for i in interfaces if i.role == InterfaceRole.EXTERNAL]
    vpn_ifaces = [i for i in interfaces if i.role == InterfaceRole.VPN]

    if firewall.raw_table_bypassed and any(_is_docker_candidate(c) for c in candidates):
        findings.append(
            DriftFinding(
                rule_id="DRIFT-003",
                severity=Severity.MEDIUM,
                verdict=Verdict.EXTERNALLY_REACHABLE,
                title="Docker raw PREROUTING direct-routing protection disabled",
                protocol="tcp",
                ip_version=4,
                bind_address="0.0.0.0",
                host_port=0,
                owner="docker-daemon",
                packet_path="external interface -> IP forwarding -> container bridge subnet (bypasses raw PREROUTING drop)",
                remediation=[
                    "Remove DOCKER_INSECURE_NO_IPTABLES_RAW=1 and set `\"allow-direct-routing\": false` in /etc/docker/daemon.json, then restart Docker."
                ],
            )
        )

    for cand in candidates:
        bind_scope, matched_iface = _classify_bind_address(
            cand.bind_address, cand.ip_version, interfaces
        )
        if bind_scope in ("loopback", "vpn", "bridge"):
            continue

        is_docker = _is_docker_candidate(cand)
        owner = (
            f"container:{cand.container_name} ({cand.container_image})"
            if cand.container_name
            else (cand.process_name or "unknown-process")
        )

        if is_docker:
            blocked = _docker_user_blocks_port(cand, firewall, external_ifaces)
        else:
            blocked = _ufw_blocks_host_port(cand, firewall)

        if blocked:
            continue

        verdict = Verdict.EXTERNALLY_REACHABLE
        if verify_bind:
            verdict = _probe_local_external_bind(cand, matched_iface, external_ifaces)

        sig = lookup_signature(cand.host_port, cand.protocol) or (
            lookup_signature(cand.container_port, cand.protocol)
            if cand.container_port
            else None
        )
        active_ext = _active_external_interfaces(external_ifaces, cand.ip_version)
        ext_label = (
            matched_iface.name
            if matched_iface
            else (", ".join(i.name for i in active_ext) or "external-ifaces")
        )

        if is_docker:
            dnat_engine = (
                "nftables docker-bridges DNAT"
                if firewall.docker_firewall_backend == "nftables"
                else "nat PREROUTING DNAT"
            )
            packet_path = (
                f"{ext_label} (IPv{cand.ip_version}) -> {dnat_engine} "
                f"({cand.bind_address}:{cand.host_port} -> {cand.container_ip or 'container'}:{cand.container_port or cand.host_port}) "
                f"-> FORWARD chain (bypasses UFW INPUT)"
            )
        else:
            fw_state = (
                f"UFW {firewall.ufw_default_incoming}"
                if firewall.ufw_active
                else "UFW inactive"
            )
            packet_path = (
                f"{ext_label} (IPv{cand.ip_version}) -> {cand.bind_address}:{cand.host_port} "
                f"-> host INPUT ({fw_state})"
            )

        if verdict == Verdict.CONFIRMED_REACHABLE:
            packet_path += " [EMPIRICAL PROBE: TCP handshake succeeded]"
        elif verdict == Verdict.PROBE_INCONCLUSIVE:
            packet_path += " [EMPIRICAL PROBE: inconclusive due to hairpin NAT or upstream filter]"

        if intent is not None:
            allowed_rule = next(
                (
                    r
                    for r in intent.allowed_public_ports
                    if r.port == cand.host_port and r.proto.lower() == cand.protocol
                ),
                None,
            )
            if allowed_rule:
                if allowed_rule.process and cand.process_name != allowed_rule.process:
                    findings.append(
                        DriftFinding(
                            rule_id="DRIFT-INTENT-PROC",
                            severity=Severity.HIGH,
                            verdict=verdict,
                            title=f"Unexpected process `{cand.process_name}` bound to allowed public port {cand.host_port}/{cand.protocol}",
                            protocol=cand.protocol,
                            ip_version=cand.ip_version,
                            bind_address=cand.bind_address,
                            host_port=cand.host_port,
                            owner=owner,
                            packet_path=packet_path,
                            remediation=[
                                f"Expected process `{allowed_rule.process}` on port {cand.host_port}/{cand.protocol}, found `{cand.process_name}`."
                            ],
                        )
                    )
                continue

            sev = (
                sig.severity
                if sig
                else (
                    Severity.HIGH
                    if cand.host_port in intent.internal_only_ports
                    else Severity.MEDIUM
                )
            )
            findings.append(
                DriftFinding(
                    rule_id="DRIFT-INTENT",
                    severity=sev,
                    verdict=verdict,
                    title=f"Undeclared public exposure on {cand.host_port}/{cand.protocol} ({sig.service_name if sig else owner})",
                    protocol=cand.protocol,
                    ip_version=cand.ip_version,
                    bind_address=cand.bind_address,
                    host_port=cand.host_port,
                    owner=owner,
                    packet_path=packet_path,
                    remediation=_build_remediation(cand, firewall, external_ifaces, vpn_ifaces),
                )
            )
            continue

        ufw_contradiction = (
            is_docker
            and firewall.ufw_active
            and firewall.ufw_default_incoming in ("deny", "reject")
        )

        if ufw_contradiction:
            sev = sig.severity if sig else Severity.HIGH
            svc_label = sig.service_name if sig else owner
            findings.append(
                DriftFinding(
                    rule_id="DRIFT-001",
                    severity=sev,
                    verdict=verdict,
                    title=f"Docker NAT bypasses active UFW deny on {cand.host_port}/{cand.protocol} ({svc_label})",
                    protocol=cand.protocol,
                    ip_version=cand.ip_version,
                    bind_address=cand.bind_address,
                    host_port=cand.host_port,
                    owner=owner,
                    packet_path=packet_path,
                    remediation=_build_remediation(cand, firewall, external_ifaces, vpn_ifaces),
                )
            )
        elif sig is not None:
            findings.append(
                DriftFinding(
                    rule_id="DRIFT-002",
                    severity=sig.severity,
                    verdict=verdict,
                    title=f"Unauthenticated-by-default service reachable: {sig.service_name} ({cand.host_port}/{cand.protocol})",
                    protocol=cand.protocol,
                    ip_version=cand.ip_version,
                    bind_address=cand.bind_address,
                    host_port=cand.host_port,
                    owner=owner,
                    packet_path=packet_path,
                    remediation=_build_remediation(cand, firewall, external_ifaces, vpn_ifaces),
                )
            )

    for route in nginx_routes or []:
        upstream_sig = lookup_signature(route.upstream_port, "tcp") if route.upstream_port else None
        is_crit = bool(
            (upstream_sig and upstream_sig.severity == Severity.CRITICAL)
            or any(route.location_uri.lower().startswith(p) for p in ("/admin", "/mcp", "/ollama"))
        )
        sev = Severity.CRITICAL if is_crit else Severity.HIGH
        active_ext = _active_external_interfaces(external_ifaces, route.ip_version)
        ext_label = ", ".join(i.name for i in active_ext) or "external-ifaces"
        findings.append(
            DriftFinding(
                rule_id="DRIFT-004",
                severity=sev,
                verdict=Verdict.EXTERNALLY_REACHABLE,
                title=f"Nginx exposes unauthenticated route {route.location_uri} -> {route.upstream_target}",
                protocol="tcp",
                ip_version=route.ip_version,
                bind_address=route.bind_address,
                host_port=route.listen_port,
                owner=f"nginx (server_name: {route.server_name})",
                packet_path=(
                    f"{ext_label} -> nginx ({route.bind_address}:{route.listen_port}) "
                    f"-> location {route.location_uri} -> proxy_pass {route.upstream_target} ({route.reason})"
                ),
                remediation=[
                    f"Restrict `location {route.location_uri}` in Nginx with IP allowlisting (`allow 10.0.0.0/8; deny all;`) or authentication (`auth_basic` / `auth_request`), then run `sudo nginx -t && sudo systemctl reload nginx`."
                ],
            )
        )

    severity_rank = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    return sorted(findings, key=lambda f: (severity_rank[f.severity], f.host_port))
