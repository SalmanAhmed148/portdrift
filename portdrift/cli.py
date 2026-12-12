from datetime import datetime, timezone
import json
import os
import platform
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from portdrift import __version__
from portdrift.collectors.docker_net import (
    collect_docker_containers,
    merge_exposure_candidates,
)
from portdrift.collectors.firewall import collect_firewall
from portdrift.collectors.nginx import collect_nginx_routes
from portdrift.collectors.sockets import collect_sockets
from portdrift.collectors.system import collect_interfaces
from portdrift.engine.correlator import analyze_exposure
from portdrift.engine.intent import load_intent_policy
from portdrift.models.schema import Severity

app = typer.Typer(
    name="portdrift",
    help="Read-only Linux packet-path & firewall exposure auditor.",
    add_completion=False,
)
console = Console()

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "blue",
}


@app.callback()
def main() -> None:
    """Read-only Linux packet-path & firewall exposure auditor."""


@app.command()
def audit(
    intent: Optional[str] = typer.Option(
        None, "--intent", "-i", help="Path to optional portdrift.yaml boundary policy."
    ),
    verify_bind: bool = typer.Option(
        False,
        "--verify-bind",
        help="Empirically probe external interface IPs via local TCP connect.",
    ),
    skip_nginx: bool = typer.Option(
        False,
        "--skip-nginx",
        help="Skip L7 Nginx reverse-proxy route auditing (`nginx -T`).",
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Emit full audit summary and findings as formatted JSON."
    ),
    jsonl_output: bool = typer.Option(
        False,
        "--jsonl",
        help="Emit one compact JSON event per finding (silent when 0 findings) for Wazuh/SIEM ingestion.",
    ),
) -> None:
    """Audit live sockets, NAT DNAT rules, Docker bindings, host firewall state, and Nginx routes."""
    if json_output and jsonl_output:
        raise typer.BadParameter("Specify either --json or --jsonl, not both.")

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0

    interfaces = collect_interfaces()
    sockets = collect_sockets()
    firewall = collect_firewall()
    containers = collect_docker_containers()
    candidates = merge_exposure_candidates(sockets, firewall, containers)
    nginx_routes = [] if skip_nginx else collect_nginx_routes()
    policy = load_intent_policy(intent)

    findings = analyze_exposure(
        candidates=candidates,
        firewall=firewall,
        interfaces=interfaces,
        intent=policy,
        verify_bind=verify_bind,
        nginx_routes=nginx_routes,
    )

    if jsonl_output:
        if not findings:
            raise typer.Exit(code=0)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        host = platform.node()
        for finding in findings:
            event = {
                "integration": "portdrift",
                "version": __version__,
                "timestamp": ts,
                "host": host,
                "ufw_active": firewall.ufw_active,
                "ufw_default_incoming": firewall.ufw_default_incoming,
                "docker_firewall_backend": firewall.docker_firewall_backend,
                **finding.model_dump(),
            }
            typer.echo(json.dumps(event, separators=(",", ":")))
        raise typer.Exit(code=1)

    if json_output:
        payload = {
            "integration": "portdrift",
            "version": __version__,
            "host": platform.node(),
            "running_as_root": is_root,
            "ufw_active": firewall.ufw_active,
            "ufw_default_incoming": firewall.ufw_default_incoming,
            "docker_firewall_backend": firewall.docker_firewall_backend,
            "userland_proxy_enabled": firewall.userland_proxy_enabled,
            "candidates_evaluated": len(candidates),
            "findings": [f.model_dump() for f in findings],
        }
        typer.echo(json.dumps(payload, indent=2))
        raise typer.Exit(code=1 if findings else 0)

    if not is_root:
        console.print(
            "[yellow]Warning: Running without sudo — UFW, firewall tables, and nginx -T may be unreadable.[/yellow]"
        )

    iface_summary = ", ".join(
        f"{i.name} ({i.role.value}: {','.join(i.ipv4_addresses) or 'no-v4'})"
        for i in interfaces
    )
    console.print(
        Panel.fit(
            f"[bold]Host:[/bold] {platform.node()} | "
            f"[bold]UFW:[/bold] {'active' if firewall.ufw_active else 'inactive'} ({firewall.ufw_default_incoming}) | "
            f"[bold]Docker Backend:[/bold] {firewall.docker_firewall_backend}\n"
            f"[bold]Interfaces:[/bold] {iface_summary}\n"
            f"[bold]Candidates Evaluated:[/bold] {len(candidates)} | [bold]Findings:[/bold] {len(findings)}",
            title=f"portdrift v{__version__} — Read-Only Exposure Audit",
        )
    )

    if not findings:
        console.print(
            "[bold green]No host-level firewall bypasses or exposed high-risk services detected.[/bold green]\n"
            "[dim]Note: Host-level verdict only — verify upstream cloud security groups / router NAT separately.[/dim]"
        )
        raise typer.Exit(code=0)

    for finding in findings:
        style = SEVERITY_COLORS[finding.severity]
        header = Text(f"[{finding.severity.value}] {finding.rule_id}: {finding.title}", style=style)
        console.print(header)
        console.print(f"  [bold]Verdict:[/bold]     {finding.verdict.value}")
        console.print(f"  [bold]Owner:[/bold]       {finding.owner}")
        console.print(f"  [bold]Bind:[/bold]        {finding.bind_address}:{finding.host_port}/{finding.protocol} (IPv{finding.ip_version})")
        console.print(f"  [bold]Packet Path:[/bold] {finding.packet_path}")
        console.print("  [bold]Remediation:[/bold]")
        for step in finding.remediation:
            console.print(f"    - {step}")
        console.print()

    raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
