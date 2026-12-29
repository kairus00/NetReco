import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

from netreco.core.banner import show_banner
from netreco.modules.dns import get_dns_records
from netreco.modules.domain import get_domain_info
from netreco.modules.subdomain import get_subdomains
from netreco.modules.ip import get_ip_info
from netreco.modules.port_scanner import scan_ports


# ==================================================
# APPLICATION CONFIGURATION
# ==================================================

APP_VERSION = "0.1.0"

app = typer.Typer(
    name="netreco",
    help=(
        "NetReco - Network Reconnaissance Toolkit\n\n"
        "Discover. Analyze. Map."
    ),
    no_args_is_help=True,
    rich_markup_mode="rich"
)

console = Console()


# ==================================================
# APPLICATION CALLBACK
# ==================================================

@app.callback()
def main():
    """NetReco - Network Reconnaissance Toolkit."""
    show_banner()


# ==================================================
# VERSION COMMAND
# ==================================================

@app.command()
def version():
    """Show NetReco version."""

    console.print(
        f"\n[bold cyan]NetReco v{APP_VERSION}[/bold cyan]"
    )
    console.print("Network Reconnaissance Toolkit")


# ==================================================
# DNS INTELLIGENCE
# ==================================================

@app.command()
def dns(
    domain: str = typer.Argument(
        ...,
        help="Target domain name."
    )
):
    """
    Retrieve DNS records.

    Supported records: A, AAAA, MX, NS, TXT and CNAME.
    """

    console.print(
        f"\n[bold cyan][*] DNS Intelligence: {domain}[/bold cyan]"
    )

    result = get_dns_records(domain)

    if result.get("error"):
        console.print(f"[red][-] {result['error']}[/red]")
        raise typer.Exit(1)

    table = Table(
        title=f"DNS Records - {domain}"
    )

    table.add_column("Record", style="cyan")
    table.add_column("Value", style="green")

    for record_type, values in result.get("records", {}).items():
        for value in values:
            table.add_row(
                record_type,
                str(value)
            )

    console.print(table)


# ==================================================
# DOMAIN INTELLIGENCE
# ==================================================

@app.command()
def domain(
    domain: str = typer.Argument(
        ...,
        help="Target domain name."
    )
):
    """
    Gather domain registration information.

    Retrieves registrar, registration dates,
    expiration dates, status and nameservers.
    """

    console.print(
        f"\n[bold cyan][*] Domain Intelligence: {domain}[/bold cyan]"
    )

    result = get_domain_info(domain)

    if result.get("error"):
        console.print(f"[red][-] {result['error']}[/red]")
        raise typer.Exit(1)

    table = Table(
        title=f"Domain Intelligence - {domain}"
    )

    table.add_column("Information", style="cyan")
    table.add_column("Value", style="green")

    for key, value in result.items():
        if key != "error":
            table.add_row(
                key.replace("_", " ").title(),
                str(value)
            )

    console.print(table)


# ==================================================
# SUBDOMAIN DISCOVERY
# ==================================================

@app.command()
def subdomain(
    domain: str = typer.Argument(
        ...,
        help="Target domain name."
    )
):
    """
    Discover subdomains using passive sources.

    Uses Certificate Transparency sources
    and checks discovered hosts over HTTP.
    """

    console.print(
        f"\n[bold cyan][*] Subdomain Discovery: {domain}[/bold cyan]"
    )

    result = get_subdomains(domain)

    if result.get("error"):
        console.print(f"[red][-] {result['error']}[/red]")
        raise typer.Exit(1)

    table = Table(
        title=f"Subdomain Intelligence - {domain}"
    )

    table.add_column("Subdomain", style="cyan")
    table.add_column("HTTP Status", style="yellow")
    table.add_column("Category", style="green")
    table.add_column("URL")

    for subdomain_name in result.get("subdomains", []):
        http_info = result.get("http_results", {}).get(
            subdomain_name, {}
        )

        table.add_row(
            subdomain_name,
            str(http_info.get("status") or "Unknown"),
            http_info.get("category") or "Unknown",
            http_info.get("url") or "N/A"
        )

    console.print(table)

    console.print(
        f"\n[bold]Total found:[/bold] {result.get('total', 0)}"
    )

    if not result.get("complete", True):
        console.print(
            "[yellow][!] Results may be incomplete.[/yellow]"
        )


# ==================================================
# IP INTELLIGENCE
# ==================================================

@app.command()
def ip(
    target: str = typer.Argument(
        ...,
        help="Target IP address or domain."
    )
):
    """
    Analyze IP addresses and gather geolocation,
    ASN and reverse DNS information.
    """

    console.print(
        f"\n[bold cyan][*] IP Intelligence: {target}[/bold cyan]"
    )

    result = get_ip_info(target)

    if result.get("error"):
        console.print(f"[red][-] {result['error']}[/red]")
        raise typer.Exit(1)

    for item in result.get("results", []):

        table = Table(
            title=f"IP Intelligence - {item.get('ip')}"
        )

        table.add_column("Information", style="cyan")
        table.add_column("Value", style="green")

        for key, value in item.items():
            table.add_row(
                key.replace("_", " ").title(),
                str(value)
            )

        console.print(table)


# ==================================================
# PORT SCANNER
# ==================================================

@app.command(
    help="Scan TCP ports and detect running services and versions."
)
def portscan(
    target: str = typer.Argument(
        ...,
        help="Target IP address or hostname."
    ),

    ports: Optional[str] = typer.Option(
        None,
        "-p",
        "--ports",
        help="Custom ports or ranges. Examples: 22,80,443 or 1-1000."
    ),

    full_scan: bool = typer.Option(
        False,
        "-fs",
        "--full-scan",
        help="Scan all 65535 TCP ports."
    ),

    timing: int = typer.Option(
        3,
        "-T",
        help="Nmap timing template (1-5). Default: T3."
    ),

    skip_host_discovery: bool = typer.Option(
        False,
        "-Pn",
        help="Skip host discovery."
    ),

    output: Optional[Path] = typer.Option(
        None,
        "-o",
        "--output",
        help="Save scan results to a JSON file."
    )
):

    """
    Scan TCP ports and identify services and versions.

    Examples:

        netreco portscan 127.0.0.1
        netreco portscan 127.0.0.1 -p 22,80,443
        netreco portscan 127.0.0.1 -p 1-5000
        netreco portscan 127.0.0.1 -fs
        netreco portscan 127.0.0.1 -T4
        netreco portscan 127.0.0.1 -Pn
        netreco portscan 127.0.0.1 -o reports/scan.json
    """

    console.print(
        f"\n[bold cyan][*] Port Scanning: {target}[/bold cyan]"
    )

    console.print(
        "[yellow][!] Only scan targets you are authorized to test.[/yellow]\n"
    )

    # RUN SCAN

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console
    ) as progress:

        task = progress.add_task(
            "Initializing Nmap scan...",
            total=None
        )

        def show_progress(message: str):
            progress.update(
                task,
                description=f"Scanning ports: {message}"
            )

        result = scan_ports(
            target=target,
            ports=ports,
            full_scan=full_scan,
            timing=timing,
            skip_host_discovery=skip_host_discovery,
            progress_callback=show_progress
        )

        progress.update(
            task,
            description="Scan completed."
        )

    # ERROR HANDLING

    if result.get("error"):
        console.print(
            f"\n[red][-] {result['error']}[/red]"
        )
        raise typer.Exit(1)

    # SCAN INFORMATION

    console.print(
        "\n[bold cyan]Scan Information[/bold cyan]"
    )

    info_table = Table(show_header=False)

    info_table.add_column("Field", style="cyan")
    info_table.add_column("Value", style="green")

    info_table.add_row(
        "Target",
        result["target"]
    )

    info_table.add_row(
        "Target IP",
        result["target_ip"] or "Unknown"
    )

    info_table.add_row(
        "Host Status",
        result["host_status"]
    )

    info_table.add_row(
        "Scan Type",
        result["scan_type"]
    )

    info_table.add_row(
        "Timing",
        f"T{result['timing']}"
    )

    info_table.add_row(
        "Scanned Ports",
        str(result["scanned_ports"])
    )

    console.print(info_table)

    # OPEN PORTS TABLE

    console.print(
        "\n[bold cyan]Open Ports[/bold cyan]"
    )

    table = Table()

    table.add_column("Port", style="cyan")
    table.add_column("Protocol")
    table.add_column("State", style="green")
    table.add_column("Service", style="yellow")
    table.add_column("Product")
    table.add_column("Version")

    for item in result["open_ports"]:
        table.add_row(
            str(item["port"]),
            item["protocol"] or "Unknown",
            item["state"].upper(),
            item["service"] or "Unknown",
            item["product"] or "Unknown",
            item["version"] or "Unknown"
        )

    if result["open_ports"]:
        console.print(table)
    else:
        console.print(
            "[yellow][!] No open TCP ports found.[/yellow]"
        )

    # SCAN SUMMARY

    console.print(
        "\n[bold cyan]Scan Summary[/bold cyan]"
    )

    summary = Table(show_header=False)

    summary.add_column("Metric", style="cyan")
    summary.add_column("Count", style="green")

    summary.add_row(
        "Open Ports",
        str(result["open_count"])
    )

    summary.add_row(
        "Closed Ports",
        str(result["closed_count"])
    )

    summary.add_row(
        "Filtered Ports",
        str(result["filtered_count"])
    )

    summary.add_row(
        "Other Ports",
        str(result["other_count"])
    )

    summary.add_row(
        "Elapsed Time",
        f"{result['elapsed_seconds']} seconds"
    )

    console.print(summary)

    # JSON REPORT

    if output:
        try:
            output.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            output.write_text(
                json.dumps(
                    result,
                    indent=4,
                    ensure_ascii=False
                ),
                encoding="utf-8"
            )

            console.print(
                f"\n[bold green][+] Report saved: {output}[/bold green]"
            )

        except OSError as error:
            console.print(
                f"\n[red][-] Could not save report: {error}[/red]"
            )
            raise typer.Exit(1)

    console.print(
        "\n[bold green][+] Port scanning completed.[/bold green]"
    )


# ==================================================
# APPLICATION ENTRY POINT
# ==================================================

if __name__ == "__main__":
    app()
