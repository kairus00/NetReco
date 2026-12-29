import requests


RDAP_URL = "https://rdap.org/domain/"


def get_domain_info(domain: str) -> dict:
    """
    Retrieve domain registration information using RDAP.
    """

    domain = domain.strip().lower()

    results = {
        "domain": domain,
        "registrar": None,
        "registration_date": None,
        "expiration_date": None,
        "last_updated": None,
        "status": [],
        "nameservers": [],
        "error": None
    }

    try:
        response = requests.get(
            f"{RDAP_URL}{domain}",
            headers={
                "Accept": "application/rdap+json",
                "User-Agent": "NetReco/0.1.0"
            },
            timeout=15
        )

        if response.status_code == 404:
            results["error"] = "Domain not found in RDAP database."
            return results

        response.raise_for_status()
        data = response.json()

        # Extract registration events
        for event in data.get("events", []):
            action = event.get("eventAction")
            date = event.get("eventDate")

            if action == "registration":
                results["registration_date"] = date

            elif action == "expiration":
                results["expiration_date"] = date

            elif action == "last changed":
                results["last_updated"] = date

        # Extract registrar
        for entity in data.get("entities", []):
            if "registrar" in entity.get("roles", []):
                vcard = entity.get("vcardArray", [])

                if len(vcard) > 1:
                    for item in vcard[1]:
                        if item[0] == "fn":
                            results["registrar"] = item[3]
                            break

                if results["registrar"]:
                    break

        # Extract domain status
        results["status"] = data.get("status", [])

        # Extract nameservers
        results["nameservers"] = [
            ns.get("ldhName")
            for ns in data.get("nameservers", [])
            if ns.get("ldhName")
        ]

    except requests.exceptions.Timeout:
        results["error"] = "RDAP request timed out."

    except requests.exceptions.ConnectionError:
        results["error"] = "Could not connect to RDAP server."

    except requests.exceptions.HTTPError as error:
        results["error"] = f"RDAP HTTP error: {error}"

    except requests.exceptions.RequestException as error:
        results["error"] = f"Request failed: {error}"

    except ValueError:
        results["error"] = "Invalid JSON response from RDAP server."

    return results
