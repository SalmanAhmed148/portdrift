import re
from typing import Optional

from portdrift.collectors.system import run_readonly_cmd
from portdrift.models.schema import NginxRouteExposure

SENSITIVE_URI_PREFIXES = (
    "/metrics",
    "/admin",
    "/actuator",
    "/mcp",
    "/swagger",
    "/api-docs",
    "/graphql",
    "/debug",
    "/pprof",
    "/ollama",
    "/v1/models",
    "/server-status",
    "/nginx_status",
    "/_cluster",
    "/_cat",
)

HIGH_RISK_UPSTREAM_PORTS = frozenset({
    2375,
    3000,
    5000,
    5432,
    5678,
    6379,
    8080,
    9090,
    9200,
    11434,
    27017,
})


def _strip_comments(text: str) -> str:
    cleaned: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        cleaned.append(s)
    return "\n".join(cleaned)


def _parse_listen_directive(arg: str) -> tuple[str, int, int, bool]:
    """Return (bind_address, port, ip_version, is_loopback)."""
    token = arg.split()[0].strip()
    if token.startswith("unix:"):
        return token, 0, 4, True

    if token.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", token)
        addr = m.group(1) if m else "::"
        port = int(m.group(2)) if (m and m.group(2)) else 80
        is_lo = addr == "::1"
        return addr, port, 6, is_lo

    if ":" in token:
        addr, port_str = token.rsplit(":", 1)
        port = int(port_str) if port_str.isdigit() else 80
        is_lo = addr.startswith("127.")
        return addr, port, 4, is_lo

    port = int(token) if token.isdigit() else 80
    return "0.0.0.0", port, 4, False


def _has_auth_or_acl(block_lines: list[str]) -> tuple[bool, bool]:
    """Return (has_auth_or_acl, explicitly_disabled_auth)."""
    has_protection = False
    auth_disabled = False
    for line in block_lines:
        if re.match(r"^auth_basic\s+off\s*;", line):
            auth_disabled = True
        elif re.match(r"^auth_basic\s+", line):
            has_protection = True
        elif re.match(r"^auth_request\s+", line):
            has_protection = True
        elif re.match(r"^deny\s+all\s*;", line):
            has_protection = True
    return has_protection, auth_disabled


def collect_nginx_routes(raw_nginx_dump: Optional[str] = None) -> list[NginxRouteExposure]:
    """Parse `nginx -T` configuration output to detect unauthenticated proxied internal routes."""
    raw = raw_nginx_dump if raw_nginx_dump is not None else run_readonly_cmd(["nginx", "-T"])
    if not raw.strip():
        return []

    cleaned = _strip_comments(raw)
    tokens = re.findall(r"[^{};]+|[{}]|;", cleaned)

    exposures: list[NginxRouteExposure] = []
    block_stack: list[dict] = []
    stmt_parts: list[str] = []

    for tok in tokens:
        if tok == "{":
            header = " ".join(stmt_parts).strip()
            stmt_parts = []
            btype = "other"
            uri = ""
            if header == "server" or header.startswith("server "):
                btype = "server"
            elif header.startswith("location "):
                btype = "location"
                loc_parts = header.split()[1:]
                uri = loc_parts[-1] if loc_parts else "/"
            block_stack.append({"type": btype, "uri": uri, "lines": [], "locations": []})
        elif tok == "}":
            stmt_parts = []
            if not block_stack:
                continue
            finished = block_stack.pop()
            if finished["type"] == "location":
                for parent in reversed(block_stack):
                    if parent["type"] == "server":
                        parent["locations"].append(finished)
                        break
            elif finished["type"] == "server":
                exposures.extend(_evaluate_server_block(finished))
        elif tok == ";":
            stmt = " ".join(stmt_parts).strip() + ";"
            stmt_parts = []
            if block_stack:
                block_stack[-1]["lines"].append(stmt)
        else:
            stmt_parts.append(tok.strip())

    return exposures


def _evaluate_server_block(server: dict) -> list[NginxRouteExposure]:
    listens: list[tuple[str, int, int, bool]] = []
    server_name = "_"

    for line in server["lines"]:
        if line.startswith("listen "):
            arg = line[len("listen ") : -1].strip()
            listens.append(_parse_listen_directive(arg))
        elif line.startswith("server_name "):
            server_name = line[len("server_name ") : -1].strip()

    if not listens:
        listens.append(("0.0.0.0", 80, 4, False))

    external_listens = [l for l in listens if not l[3]]
    if not external_listens:
        return []

    srv_protected, _ = _has_auth_or_acl(server["lines"])
    findings: list[NginxRouteExposure] = []

    for loc in server["locations"]:
        proxy_target: Optional[str] = None
        for line in loc["lines"]:
            m = re.match(r"^(?:proxy_pass|grpc_pass|uwsgi_pass|fastcgi_pass)\s+([^;]+);", line)
            if m:
                proxy_target = m.group(1).strip()
                break

        if not proxy_target:
            continue

        loc_protected, loc_auth_off = _has_auth_or_acl(loc["lines"])
        effective_protected = loc_protected or (srv_protected and not loc_auth_off)
        if effective_protected:
            continue

        uri = loc["uri"]
        port_m = re.search(r":(\d+)(?:/|$)", proxy_target)
        upstream_port = int(port_m.group(1)) if port_m else None

        sensitive_uri = any(uri.lower().startswith(p) for p in SENSITIVE_URI_PREFIXES)
        risky_upstream = upstream_port in HIGH_RISK_UPSTREAM_PORTS

        if not (sensitive_uri or risky_upstream):
            continue

        reason = (
            f"sensitive route `{uri}` proxied without auth_basic/auth_request or IP ACL"
            if sensitive_uri
            else f"high-risk internal upstream port {upstream_port} proxied without auth or IP ACL"
        )

        bind_addr, listen_port, ip_ver, _ = external_listens[0]
        findings.append(
            NginxRouteExposure(
                server_name=server_name,
                listen_port=listen_port,
                ip_version=ip_ver,
                bind_address=bind_addr,
                location_uri=uri,
                upstream_target=proxy_target,
                upstream_port=upstream_port,
                reason=reason,
            )
        )

    return findings
