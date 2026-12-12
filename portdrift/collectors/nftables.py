import json
from typing import Optional

from portdrift.collectors.system import run_readonly_cmd
from portdrift.models.schema import NatDnatRule


def _extract_ports(rhs: object) -> list[int]:
    if isinstance(rhs, int):
        return [rhs]
    if isinstance(rhs, dict) and "set" in rhs:
        return [int(x) for x in rhs["set"] if isinstance(x, int)]
    return []


def _extract_strings(rhs: object) -> list[str]:
    if isinstance(rhs, str):
        return [rhs]
    if isinstance(rhs, dict) and "set" in rhs:
        return [str(x) for x in rhs["set"] if isinstance(x, str)]
    return []


def collect_nftables(
    raw_nft_json: Optional[str] = None,
) -> tuple[list[dict], list[NatDnatRule]]:
    """Parse `nft -j list ruleset` for non-Docker forward drop rules and NAT DNAT rules."""
    raw = raw_nft_json if raw_nft_json is not None else run_readonly_cmd(["nft", "-j", "list", "ruleset"])
    if not raw.strip().startswith("{"):
        return [], []

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return [], []

    entries = data.get("nftables", [])
    forward_chains: set[tuple[str, str, str]] = set()
    nat_prerouting_chains: set[tuple[str, str, str]] = set()

    for item in entries:
        chain = item.get("chain")
        if not chain:
            continue
        key = (chain.get("family", ""), chain.get("table", ""), chain.get("name", ""))
        hook = chain.get("hook")
        ctype = chain.get("type")
        if hook == "forward" and ctype == "filter":
            forward_chains.add(key)
        elif hook == "prerouting" and ctype == "nat":
            nat_prerouting_chains.add(key)

    drop_rules: list[dict] = []
    dnat_rules: list[NatDnatRule] = []

    for item in entries:
        rule = item.get("rule")
        if not rule:
            continue

        family = rule.get("family", "")
        table = rule.get("table", "")
        chain = rule.get("chain", "")
        exprs = rule.get("expr", [])
        key = (family, table, chain)

        if key in forward_chains and table != "docker-bridges":
            verdict: Optional[str] = None
            iifnames: list[str] = []
            protos: list[str] = []
            ct_orig_dports: list[int] = []
            dports: list[int] = []
            has_established = False

            for expr in exprs:
                if "drop" in expr:
                    verdict = "drop"
                elif "reject" in expr:
                    verdict = "reject"
                elif "match" in expr:
                    m = expr["match"]
                    left = m.get("left", {})
                    right = m.get("right")
                    if "meta" in left:
                        mkey = left["meta"].get("key")
                        if mkey == "iifname":
                            iifnames.extend(_extract_strings(right))
                        elif mkey == "l4proto":
                            protos.extend(_extract_strings(right))
                    elif "ct" in left:
                        ct = left["ct"]
                        if ct.get("key") == "state":
                            states = _extract_strings(right)
                            if any(s in ("established", "related") for s in states):
                                has_established = True
                        elif ct.get("key") == "proto-dst" and ct.get("dir") == "original":
                            ct_orig_dports.extend(_extract_ports(right))
                    elif "payload" in left:
                        pl = left["payload"]
                        if pl.get("field") == "dport":
                            proto = pl.get("protocol")
                            if proto in ("tcp", "udp"):
                                protos.append(proto)
                            dports.extend(_extract_ports(right))

            if verdict in ("drop", "reject") and not has_established:
                drop_rules.append({
                    "family": family,
                    "table": table,
                    "chain": chain,
                    "iifnames": iifnames,
                    "protocols": [p.lower() for p in protos],
                    "ct_orig_dports": ct_orig_dports,
                    "dports": dports,
                })

        elif key in nat_prerouting_chains:
            proto = "tcp"
            host_port: Optional[int] = None
            target_ip: Optional[str] = None
            target_port: Optional[int] = None

            for expr in exprs:
                if "match" in expr:
                    left = expr["match"].get("left", {})
                    right = expr["match"].get("right")
                    if "payload" in left and left["payload"].get("field") == "dport":
                        proto = left["payload"].get("protocol", "tcp")
                        ports = _extract_ports(right)
                        if ports:
                            host_port = ports[0]
                elif "dnat" in expr:
                    dnat = expr["dnat"]
                    if isinstance(dnat.get("addr"), str):
                        target_ip = dnat["addr"]
                    if isinstance(dnat.get("port"), int):
                        target_port = dnat["port"]

            if host_port and target_ip:
                ip_ver = 6 if (family == "ip6" or ":" in target_ip) else 4
                dnat_rules.append(
                    NatDnatRule(
                        protocol=proto.lower(),
                        ip_version=ip_ver,
                        host_port=host_port,
                        target_ip=target_ip,
                        target_port=target_port or host_port,
                    )
                )

    return drop_rules, dnat_rules
