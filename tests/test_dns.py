import dns.resolver
import dns.exception

from netreco.modules.dns import get_dns_records


def test_dns_records_success(monkeypatch):
    class FakeAnswer:
        def to_text(self):
            return "93.184.216.34"

    class FakeResolver:
        timeout = None
        lifetime = None

        def resolve(self, domain, record_type):
            return [FakeAnswer()]

    monkeypatch.setattr(
        "netreco.modules.dns.dns.resolver.Resolver",
        FakeResolver
    )

    result = get_dns_records("example.com")

    assert result["domain"] == "example.com"
    assert result["records"]["A"] == ["93.184.216.34"]
    assert result["errors"] == {}


def test_dns_no_answer(monkeypatch):
    class FakeResolver:
        timeout = None
        lifetime = None

        def resolve(self, domain, record_type):
            raise dns.resolver.NoAnswer()

    monkeypatch.setattr(
        "netreco.modules.dns.dns.resolver.Resolver",
        FakeResolver
    )

    result = get_dns_records("example.com")

    assert result["records"]["A"] == []
    assert result["errors"] == {}


def test_dns_nxdomain(monkeypatch):
    class FakeResolver:
        timeout = None
        lifetime = None

        def resolve(self, domain, record_type):
            raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(
        "netreco.modules.dns.dns.resolver.Resolver",
        FakeResolver
    )

    result = get_dns_records("nonexistent.example")

    assert result["errors"]["domain"] == "Domain does not exist."


def test_dns_timeout(monkeypatch):
    class FakeResolver:
        timeout = None
        lifetime = None

        def resolve(self, domain, record_type):
            raise dns.exception.Timeout()

    monkeypatch.setattr(
        "netreco.modules.dns.dns.resolver.Resolver",
        FakeResolver
    )

    result = get_dns_records("example.com")

    assert result["errors"]["A"] == "DNS query timed out."

