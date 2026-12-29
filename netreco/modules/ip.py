import ipaddress
import socket

import requests


IP_API_URL = "https://ipwho.is/"
HEADERS = {
    "User-Agent": "NetReco/0.1.0",
    "Accept": "application/json"
}


def resolve_target(target: str) -> list:
    """
    Resolve a domain or validate an IP address.
    Returns a list of unique IP addresses.
    """

    target = target.strip()

    try:
        ip = ipaddress.ip_address(target)
        return [str(ip)]

    except ValueError:
        pass

    try:
        addresses = socket.getaddrinfo(
            target,
            None,
            type=socket.SOCK_STREAM
        )

        ips = list(dict.fromkeys(
            result[4][0] for result in addresses
        ))

        return ips

    except socket.gaierror:
        return []


def get_reverse_dns(ip: str) -> str | None:
    """
    Perform reverse DNS lookup for an IP address.
    """

    try:
        hostname, aliases, addresses = socket.gethostbyaddr(ip)
        return hostname

    except (socket.herror, socket.gaierror, TimeoutError):
        return None


def get_single_ip_info(ip: str) -> dict:
    """
    Retrieve intelligence information about a single IP.
    """

    result = {
        "ip": ip,
        "version": None,
        "country": None,
        "region": None,
        "city": None,
        "latitude": None,
        "longitude": None,
        "isp": None,
        "organization": None,
        "asn": None,
        "timezone": None,
        "reverse_dns": None,
        "source": "ipwho.is",
        "error": None
    }

    try:
        ip_obj = ipaddress.ip_address(ip)
        result["version"] = f"IPv{ip_obj.version}"

        # Private and reserved addresses cannot be
        # meaningfully geolocated through this service.
        if not ip_obj.is_global:
            result["error"] = "Private or non-global IP address."
            result["reverse_dns"] = get_reverse_dns(ip)
            return result

        response = requests.get(
            f"{IP_API_URL}{ip}",
            headers=HEADERS,
            timeout=10
        )

        response.raise_for_status()
        data = response.json()

        if not data.get("success", False):
            result["error"] = data.get(
                "message",
                "IP intelligence lookup failed."
            )
            return result

        connection = data.get("connection") or {}
        timezone = data.get("timezone") or {}

        result.update({
            "country": data.get("country"),
            "region": data.get("region"),
            "city": data.get("city"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "isp": connection.get("isp"),
            "organization": connection.get("org"),
            "asn": connection.get("asn"),
            "timezone": timezone.get("id")
        })

        result["reverse_dns"] = get_reverse_dns(ip)

    except requests.exceptions.Timeout:
        result["error"] = "IP intelligence request timed out."

    except requests.exceptions.ConnectionError:
        result["error"] = "Could not connect to IP intelligence service."

    except requests.exceptions.RequestException as error:
        result["error"] = f"Request failed: {error}"

    except ValueError:
        result["error"] = "Invalid response from IP intelligence service."

    return result


def get_ip_info(target: str) -> dict:
    """
    Main IP intelligence function.
    Accepts either a domain or an IP address.
    """

    target = target.strip()

    results = {
        "target": target,
        "resolved_ips": [],
        "results": [],
        "error": None
    }

    if not target:
        results["error"] = "Target cannot be empty."
        return results

    ips = resolve_target(target)

    if not ips:
        results["error"] = "Could not resolve target to an IP address."
        return results

    results["resolved_ips"] = ips

    for ip in ips:
        ip_info = get_single_ip_info(ip)
        results["results"].append(ip_info)

    return results
