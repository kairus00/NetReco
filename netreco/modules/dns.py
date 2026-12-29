import dns.resolver
import dns.exception


def get_dns_records(domain: str) -> dict:
    """
    Retrieve DNS records for a domain.
    """

    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]

    results = {
        "domain": domain,
        "records": {},
        "errors": {}
    }

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    for record_type in record_types:
        try:
            answers = resolver.resolve(domain, record_type)

            results["records"][record_type] = [
                answer.to_text() for answer in answers
            ]

        except dns.resolver.NoAnswer:
            results["records"][record_type] = []

        except dns.resolver.NXDOMAIN:
            results["errors"]["domain"] = "Domain does not exist."
            break

        except dns.exception.Timeout:
            results["errors"][record_type] = "DNS query timed out."

        except Exception as error:
            results["errors"][record_type] = str(error)

    return results
