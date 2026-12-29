import requests

from netreco.modules.domain import get_domain_info


def test_domain_info_success(monkeypatch):
    class FakeResponse:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {
                "events": [
                    {
                        "eventAction": "registration",
                        "eventDate": "2020-01-01"
                    },
                    {
                        "eventAction": "expiration",
                        "eventDate": "2030-01-01"
                    },
                    {
                        "eventAction": "last changed",
                        "eventDate": "2025-01-01"
                    }
                ],
                "entities": [
                    {
                        "roles": ["registrar"],
                        "vcardArray": [
                            "vcard",
                            [
                                ["fn", {}, "text", "Example Registrar"]
                            ]
                        ]
                    }
                ],
                "status": ["active"],
                "nameservers": [
                    {"ldhName": "NS1.EXAMPLE.COM"},
                    {"ldhName": "NS2.EXAMPLE.COM"}
                ]
            }

    monkeypatch.setattr(
        "netreco.modules.domain.requests.get",
        lambda *args, **kwargs: FakeResponse()
    )

    result = get_domain_info(" Example.COM ")

    assert result["domain"] == "example.com"
    assert result["registrar"] == "Example Registrar"
    assert result["registration_date"] == "2020-01-01"
    assert result["expiration_date"] == "2030-01-01"
    assert result["last_updated"] == "2025-01-01"
    assert result["status"] == ["active"]
    assert result["nameservers"] == [
        "NS1.EXAMPLE.COM",
        "NS2.EXAMPLE.COM"
    ]
    assert result["error"] is None


def test_domain_not_found(monkeypatch):
    class FakeResponse:
        status_code = 404

    monkeypatch.setattr(
        "netreco.modules.domain.requests.get",
        lambda *args, **kwargs: FakeResponse()
    )

    result = get_domain_info("example.com")

    assert result["error"] == "Domain not found in RDAP database."


def test_domain_timeout(monkeypatch):
    def fake_get(*args, **kwargs):
        raise requests.exceptions.Timeout()

    monkeypatch.setattr(
        "netreco.modules.domain.requests.get",
        fake_get
    )

    result = get_domain_info("example.com")

    assert result["error"] == "RDAP request timed out."


def test_domain_connection_error(monkeypatch):
    def fake_get(*args, **kwargs):
        raise requests.exceptions.ConnectionError()

    monkeypatch.setattr(
        "netreco.modules.domain.requests.get",
        fake_get
    )

    result = get_domain_info("example.com")

    assert result["error"] == "Could not connect to RDAP server."
