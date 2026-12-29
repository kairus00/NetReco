import pytest

from netreco.modules.port_scanner import validate_ports, scan_ports


# ==========================================
# PORT VALIDATION TESTS
# ==========================================

@pytest.mark.parametrize("ports", [
    "80",
    "443",
    "22,80,443",
    "1-1000",
    "20-80,443",
    "1-65535",
    " 80 ",
    "22, 80, 443"
])
def test_valid_ports(ports):
    valid, error = validate_ports(ports)

    assert valid is True
    assert error is None


@pytest.mark.parametrize("ports", [
    "",
    " ",
    "0",
    "65536",
    "-1",
    "80,",
    ",80",
    "80,,443",
    "abc",
    "80,abc",
    "100-50",
    "0-100",
    "1-65536",
    "1-100-200"
])
def test_invalid_ports(ports):
    valid, error = validate_ports(ports)

    assert valid is False
    assert error is not None


# ==========================================
# SCAN VALIDATION TESTS
# ==========================================

def test_scan_empty_target():
    result = scan_ports("")

    assert result["error"] is not None
    assert "Target cannot be empty" in result["error"]


@pytest.mark.parametrize("timing", [0, 6, -1, 10])
def test_scan_invalid_timing(timing):
    result = scan_ports(
        "127.0.0.1",
        timing=timing
    )

    assert result["error"] is not None
    assert "Invalid timing value" in result["error"]


def test_scan_full_and_custom_ports_conflict():
    result = scan_ports(
        "127.0.0.1",
        ports="80,443",
        full_scan=True
    )

    assert result["error"] is not None
    assert "Conflicting scan options" in result["error"]


def test_scan_nmap_not_installed(monkeypatch):
    monkeypatch.setattr(
        "netreco.modules.port_scanner.check_nmap",
        lambda: False
    )

    result = scan_ports("127.0.0.1")

    assert result["error"] is not None
    assert "Nmap is not installed" in result["error"]
