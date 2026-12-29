import re
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET

from datetime import datetime, timezone
from typing import Callable


NETRECO_VERSION = "0.1.0"


def check_nmap() -> bool:
    """Check whether Nmap is installed."""
    return shutil.which("nmap") is not None


def get_nmap_version() -> str:
    """Get installed Nmap version."""

    try:
        result = subprocess.run(
            ["nmap", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False
        )

        if result.stdout:
            return result.stdout.splitlines()[0].strip()

    except (OSError, subprocess.TimeoutExpired):
        pass

    return "Unknown"


def validate_ports(ports: str) -> tuple[bool, str | None]:
    """Validate custom port input."""

    if not ports or not ports.strip():
        return False, (
            "Port specification is empty.\n"
            "Reason: You must specify at least one port.\n"
            "Correct usage: -p 80 or -p 22,80,443\n"
            "Example: netreco portscan example.com -p 22,80,443"
        )

    try:
        for item in ports.split(","):
            item = item.strip()

            if not item:
                return False, (
                    "Empty port entry detected.\n"
                    "Reason: A comma must be followed by a valid port.\n"
                    "Correct usage: -p 22,80,443\n"
                    "Example: netreco portscan example.com -p 22,80,443"
                )

            if "-" in item:
                parts = item.split("-")

                if len(parts) != 2:
                    return False, (
                        f"Invalid port range: {item}\n"
                        "Reason: A port range must contain exactly "
                        "two port numbers.\n"
                        "Correct usage: -p START-END\n"
                        "Example: netreco portscan example.com -p 1-1000"
                    )

                start, end = map(int, parts)

                if not (1 <= start <= 65535 and 1 <= end <= 65535):
                    return False, (
                        f"Invalid port range: {item}\n"
                        "Reason: Ports must be between 1 and 65535.\n"
                        "Correct usage: -p 1-65535\n"
                        "Example: netreco portscan example.com -p 1-1000"
                    )

                if start > end:
                    return False, (
                        f"Invalid port range: {item}\n"
                        "Reason: The starting port cannot be greater "
                        "than the ending port.\n"
                        "Correct usage: -p START-END\n"
                        "Example: netreco portscan example.com -p 20-80"
                    )

            else:
                port = int(item)

                if not 1 <= port <= 65535:
                    return False, (
                        f"Invalid port number: {port}\n"
                        "Reason: Port numbers must be between 1 and 65535.\n"
                        "Correct usage: -p PORT\n"
                        "Example: netreco portscan example.com -p 443"
                    )

        return True, None

    except ValueError:
        return False, (
            f"Invalid port format: {ports}\n"
            "Reason: Port specifications must contain numbers "
            "or valid port ranges.\n"
            "Correct usage: -p 22,80,443 or -p 1-1000\n"
            "Example: netreco portscan example.com -p 22,80,443"
        )


def scan_ports(
    target: str,
    ports: str | None = None,
    full_scan: bool = False,
    timing: int = 3,
    skip_host_discovery: bool = False,
    progress_callback: Callable[[str], None] | None = None
) -> dict:
    """
    Scan TCP ports using Nmap.

    Default: Top 1000 TCP ports.
    Custom: Specific ports or ranges.
    Full scan: All 65535 TCP ports.
    Service and version detection are always enabled.
    """

    results = {
        "target": target,
        "target_ip": None,
        "host_status": "unknown",
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "scan_type": None,
        "timing": timing,
        "scanned_ports": 0,
        "open_count": 0,
        "closed_count": 0,
        "filtered_count": 0,
        "other_count": 0,
        "elapsed_seconds": None,
        "open_ports": [],
        "netreco_version": NETRECO_VERSION,
        "nmap_version": None,
        "error": None
    }

    if not target or not target.strip():
        results["error"] = (
            "Target cannot be empty.\n"
            "Reason: You must provide an IP address or hostname.\n"
            "Correct usage: netreco portscan TARGET\n"
            "Example: netreco portscan 127.0.0.1"
        )
        return results

    target = target.strip()
    results["target"] = target

    if not 1 <= timing <= 5:
        results["error"] = (
            f"Invalid timing value: {timing}\n"
            "Reason: Nmap timing must be between 1 and 5.\n"
            "Correct usage: -T1, -T2, -T3, -T4 or -T5\n"
            "Example: netreco portscan example.com -T3"
        )
        return results

    if full_scan and ports:
        results["error"] = (
            "Conflicting scan options detected.\n"
            "Reason: Full scan and custom ports cannot be used together.\n"
            "Correct usage: Use either -fs or -p.\n"
            "Example 1: netreco portscan example.com -fs\n"
            "Example 2: netreco portscan example.com -p 22,80,443"
        )
        return results

    if ports:
        valid, error = validate_ports(ports)

        if not valid:
            results["error"] = error
            return results

        results["scan_type"] = f"Custom TCP ports: {ports}"

    elif full_scan:
        results["scan_type"] = "Full TCP scan (1-65535)"

    else:
        results["scan_type"] = "Top 1000 TCP ports"

    if not check_nmap():
        results["error"] = (
            "Nmap is not installed or not found in PATH.\n"
            "Reason: NetReco requires Nmap to perform port scanning.\n"
            "Solution: Install Nmap and make sure it is available in PATH.\n"
            "Ubuntu/Debian: sudo apt install nmap\n"
            "Check installation: nmap --version"
        )
        return results

    results["nmap_version"] = get_nmap_version()

    command = [
        "nmap",
        "-sT",
        "-sV",
        f"-T{timing}",
        "--stats-every",
        "1s",
        "-oX",
        "-"
    ]

    if skip_host_discovery:
        command.append("-Pn")

    if full_scan:
        command.append("-p-")
    elif ports:
        command.extend(["-p", ports])
    else:
        command.extend(["--top-ports", "1000"])

    command.extend(["--", target])

    try:
        with tempfile.TemporaryFile() as stdout_file, \
             tempfile.TemporaryFile() as stderr_file:

            process = subprocess.Popen(
                command,
                stdout=stdout_file,
                stderr=stderr_file
            )

            start_time = time.monotonic()
            last_progress = ""

            while process.poll() is None:

                if time.monotonic() - start_time > 1800:
                    process.kill()
                    process.wait()

                    results["error"] = (
                        "Nmap scan timed out after 30 minutes.\n"
                        "Reason: The scan did not finish within the "
                        "allowed time.\n"
                        "Suggestions: Try scanning fewer ports or "
                        "using a different timing value.\n"
                        "Example: netreco portscan example.com "
                        "-p 80,443 -T4"
                    )
                    return results

                stderr_file.seek(0)
                stderr_data = stderr_file.read().decode(
                    "utf-8", errors="replace"
                )

                progress_lines = re.findall(
                    r".*?(\d+(?:\.\d+)?% done).*",
                    stderr_data
                )

                if progress_lines:
                    current_progress = progress_lines[-1]

                    if current_progress != last_progress:
                        last_progress = current_progress

                        if progress_callback:
                            progress_callback(current_progress)

                time.sleep(0.5)

            stdout_file.seek(0)
            xml_output = stdout_file.read().decode(
                "utf-8", errors="replace"
            )

            stderr_file.seek(0)
            stderr_output = stderr_file.read().decode(
                "utf-8", errors="replace"
            )

        if not xml_output.strip():
            results["error"] = (
                "Nmap returned empty output.\n"
                "Reason: The scan did not produce valid XML results.\n"
                f"Details: {stderr_output.strip() or 'No additional details.'}\n"
                "Suggestion: Check the target and your network connection."
            )
            return results

        root = ET.fromstring(xml_output)

        scaninfo = root.find("./scaninfo")

        if scaninfo is not None:
            results["scanned_ports"] = int(
                scaninfo.get("numservices", 0)
            )

        for host in root.findall("host"):

            status = host.find("status")

            if status is not None:
                results["host_status"] = status.get(
                    "state", "unknown"
                )

            for address in host.findall("address"):
                if address.get("addrtype") in ("ipv4", "ipv6"):
                    results["target_ip"] = address.get("addr")
                    break

            for port in host.findall("./ports/port"):

                state_element = port.find("state")

                if state_element is None:
                    continue

                state = state_element.get("state", "unknown")

                if state == "open":
                    results["open_count"] += 1

                    service = port.find("service")

                    service_info = {
                        "port": int(port.get("portid")),
                        "protocol": port.get("protocol"),
                        "state": state,
                        "service": None,
                        "product": None,
                        "version": None,
                        "extra_info": None,
                        "tunnel": None
                    }

                    if service is not None:
                        service_info.update({
                            "service": service.get("name"),
                            "product": service.get("product"),
                            "version": service.get("version"),
                            "extra_info": service.get("extrainfo"),
                            "tunnel": service.get("tunnel")
                        })

                    results["open_ports"].append(service_info)

                elif state == "closed":
                    results["closed_count"] += 1

                elif state == "filtered":
                    results["filtered_count"] += 1

                else:
                    results["other_count"] += 1

            for extra in host.findall("./ports/extraports"):
                state = extra.get("state", "unknown")
                count = int(extra.get("count", 0))

                if state == "closed":
                    results["closed_count"] += count

                elif state == "filtered":
                    results["filtered_count"] += count

                else:
                    results["other_count"] += count

        finished = root.find("./runstats/finished")

        if finished is not None:
            elapsed = finished.get("elapsed")

            if elapsed is not None:
                results["elapsed_seconds"] = float(elapsed)

        results["open_ports"].sort(
            key=lambda item: item["port"]
        )

        if process.returncode != 0:
            results["error"] = (
                "Nmap scan failed.\n"
                f"Reason: Nmap exited with code {process.returncode}.\n"
                f"Details: {stderr_output.strip() or 'No additional details.'}\n"
                "Suggestion: Check the target, Nmap installation "
                "and scan permissions."
            )

    except ET.ParseError:
        results["error"] = (
            "Could not parse Nmap XML output.\n"
            "Reason: Nmap returned data in an unexpected format.\n"
            "Suggestion: Try running the scan again and check "
            "your Nmap installation."
        )

    except OSError as error:
        results["error"] = (
            "A system error occurred while running Nmap.\n"
            f"Details: {error}\n"
            "Suggestion: Check Nmap installation and system permissions."
        )

    return results
