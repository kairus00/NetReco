import socket
import requests

from netreco.modules.subdomain import (
    validate_domain,
    extract_subdomains,
    check_http,
    get_subdomains
)


def test_validate_domain():
    assert validate_domain("EXAMPLE.COM") == "example.com"
    assert validate_domain("example.com.") == "example.com"
    assert validate_domain("sub.example.com") == "sub.example.com"
    assert validate_domain("-example.com") is None
    assert validate_domain("example-.com") is None
    assert validate_domain("invalid") is None


def test_extract_subdomains():
    names = [
        "*.www.example.com",
        "api.example.com",
        "example.com",
        "other.com",
        "api.example.com",
        None
    ]

    result = extract_subdomains(names, "example.com")

    assert result == {
        "www.example.com",
        "api.example.com"
    }


def test_check_http_dns_error(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        raise socket.gaierror()

    monkeypatch.setattr(
        "netreco.modules.subdomain.socket.getaddrinfo",
        fake_getaddrinfo
    )

    result = check_http("missing.example.com")

    assert result["status"] is None
    assert result["category"] == "DNS Error"
    assert result["url"] is None


def test_check_http_success(monkeypatch):
    class FakeResponse:
        status_code = 200

        def close(self):
            pass

    monkeypatch.setattr(
        "netreco.modules.subdomain.socket.getaddrinfo",
        lambda *args, **kwargs: []
    )

    monkeypatch.setattr(
        "netreco.modules.subdomain.requests.get",
        lambda *args, **kwargs: FakeResponse()
    )

    result = check_http("www.example.com")

    assert result["status"] == 200
    assert result["category"] == "Success"
    assert result["url"] == "https://www.example.com"


def test_get_subdomains_invalid_domain():
    result = get_subdomains("invalid")

    assert result["error"] == "Invalid domain name."
    assert result["subdomains"] == []
    assert result["total"] == 0


def test_get_subdomains_success(monkeypatch):
    monkeypatch.setattr(
        "netreco.modules.subdomain.search_crtsh",
        lambda domain: {"www.example.com", "api.example.com"}
    )

    monkeypatch.setattr(
        "netreco.modules.subdomain.check_http",
        lambda subdomain: {
            "status": 200,
            "category": "Success",
            "url": f"https://{subdomain}"
        }
    )

    result = get_subdomains("example.com")

    assert result["domain"] == "example.com"
    assert result["source"] == "crt.sh"
    assert result["complete"] is True
    assert result["total"] == 2
    assert len(result["http_results"]) == 2
    assert result["error"] is None
