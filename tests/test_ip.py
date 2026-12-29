import socket

from netreco.modules.ip import (
    resolve_target,
    get_reverse_dns,
    get_single_ip_info,
    get_ip_info
)


def test_resolve_valid_ip():
    result = resolve_target("8.8.8.8")

    assert result == ["8.8.8.8"]


def test_resolve_invalid_domain(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        raise socket.gaierror()

    monkeypatch.setattr(
        "netreco.modules.ip.socket.getaddrinfo",
        fake_getaddrinfo
    )

    result = resolve_target("invalid-domain.example")

    assert result == []


def test_private_ip_info():
    result = get_single_ip_info("192.168.1.1")

    assert result["ip"] == "192.168.1.1"
    assert result["version"] == "IPv4"
    assert result["error"] == "Private or non-global IP address."


def test_reverse_dns_failure(monkeypatch):
    def fake_gethostbyaddr(ip):
        raise socket.herror()

    monkeypatch.setattr(
        "netreco.modules.ip.socket.gethostbyaddr",
        fake_gethostbyaddr
    )

    result = get_reverse_dns("192.168.1.1")

    assert result is None


def test_ip_info_empty_target():
    result = get_ip_info("")

    assert result["error"] == "Target cannot be empty."
    assert result["resolved_ips"] == []
    assert result["results"] == []


def test_ip_info_unresolvable_target(monkeypatch):
    monkeypatch.setattr(
        "netreco.modules.ip.resolve_target",
        lambda target: []
    )

    result = get_ip_info("invalid-domain.example")

    assert result["error"] == "Could not resolve target to an IP address."
    assert result["resolved_ips"] == []
    assert result["results"] == []
