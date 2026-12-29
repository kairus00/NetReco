import re
import time
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests


CRT_SH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"

HEADERS = {
    "User-Agent": "NetReco/0.1.0"
}


def validate_domain(domain: str):
    domain = domain.strip().lower().rstrip(".")

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return None

    labels = domain.split(".")

    if (
        len(labels) < 2
        or len(domain) > 253
        or any(
            not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                label
            )
            for label in labels
        )
    ):
        return None

    return domain


def extract_subdomains(names, domain):
    discovered = set()

    for name in names:
        if not isinstance(name, str):
            continue

        name = name.strip().lower().rstrip(".")

        if name.startswith("*."):
            name = name[2:]

        if name.endswith("." + domain) and name != domain:
            discovered.add(name)

    return discovered


def search_crtsh(domain):
    last_error = None

    for attempt in range(2):
        try:
            response = requests.get(
                CRT_SH_URL,
                params={
                    "q": f"%.{domain}",
                    "output": "json"
                },
                headers=HEADERS,
                timeout=30
            )

            response.raise_for_status()
            data = response.json()

            if not isinstance(data, list):
                raise ValueError("Unexpected crt.sh response.")

            names = []

            for entry in data:
                names.extend(
                    entry.get("name_value", "").splitlines()
                )

            return extract_subdomains(names, domain)

        except (
            requests.exceptions.RequestException,
            ValueError
        ) as error:
            last_error = error

            if attempt == 0:
                time.sleep(2)

    raise RuntimeError(f"crt.sh failed: {last_error}")


def search_certspotter(domain):
    discovered = set()
    after = None
    max_pages = 10

    for _ in range(max_pages):
        params = {
            "domain": domain,
            "include_subdomains": "true",
            "expand": "dns_names"
        }

        if after:
            params["after"] = after

        response = requests.get(
            CERTSPOTTER_URL,
            params=params,
            headers=HEADERS,
            timeout=20
        )

        response.raise_for_status()
        data = response.json()

        if not isinstance(data, list):
            raise ValueError("Unexpected Cert Spotter response.")

        if not data:
            return discovered, True

        for entry in data:
            discovered.update(
                extract_subdomains(
                    entry.get("dns_names", []),
                    domain
                )
            )

        after = data[-1].get("id")

        if not after:
            return discovered, False

    return discovered, False

def check_http(subdomain):
    """
    Check DNS resolution and HTTP/HTTPS availability.
    Redirects are not followed.
    """

    # First, check DNS resolution.
    try:
        socket.getaddrinfo(
            subdomain,
            443,
            type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        return {
            "status": None,
            "category": "DNS Error",
            "url": None
        }

    errors = []

    # Check HTTPS first, then HTTP.
    for scheme in ("https", "http"):
        url = f"{scheme}://{subdomain}"

        try:
            response = requests.get(
                url,
                headers=HEADERS,
                timeout=(3, 6),
                allow_redirects=False,
                stream=True
            )

            status = response.status_code
            response.close()

            if 200 <= status < 300:
                category = "Success"
            elif 300 <= status < 400:
                category = "Redirect"
            elif 400 <= status < 500:
                category = "Client Error"
            elif 500 <= status < 600:
                category = "Server Error"
            else:
                category = "Other"

            return {
                "status": status,
                "category": category,
                "url": url
            }

        except requests.exceptions.SSLError:
            errors.append(f"{scheme.upper()}: SSL Error")

        except requests.exceptions.Timeout:
            errors.append(f"{scheme.upper()}: Timeout")

        except requests.exceptions.ConnectionError:
            errors.append(f"{scheme.upper()}: Connection Error")

        except requests.exceptions.RequestException:
            errors.append(f"{scheme.upper()}: Request Error")

    return {
        "status": None,
        "category": "; ".join(errors),
        "url": None
    }

def get_subdomains(domain: str) -> dict:
    domain = validate_domain(domain)

    results = {
        "domain": domain,
        "source": None,
        "sources_attempted": [],
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "subdomains": [],
        "http_results": {},
        "total": 0,
        "complete": False,
        "error": None
    }

    if not domain:
        results["error"] = "Invalid domain name."
        return results

    results["sources_attempted"].append("crt.sh")

    try:
        discovered = search_crtsh(domain)
        results["source"] = "crt.sh"
        results["complete"] = True

    except RuntimeError as crt_error:
        results["sources_attempted"].append("Cert Spotter")

        try:
            discovered, complete = search_certspotter(domain)

            results["source"] = "Cert Spotter"
            results["complete"] = complete

        except (
            requests.exceptions.RequestException,
            ValueError
        ) as fallback_error:
            results["error"] = (
                f"crt.sh unavailable: {crt_error}. "
                f"Cert Spotter failed: {fallback_error}"
            )
            return results

    results["subdomains"] = sorted(discovered)
    results["total"] = len(discovered)

    # HTTP checking is now part of normal subdomain discovery.
    with ThreadPoolExecutor(max_workers=10) as executor:
        checks = executor.map(check_http, results["subdomains"])

        for subdomain, check in zip(results["subdomains"], checks):
            results["http_results"][subdomain] = check

    return results
