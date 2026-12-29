# NetReco

**Network Reconnaissance Toolkit**

Discover. Analyze. Map.

NetReco is a command-line network reconnaissance toolkit designed to help security researchers, penetration testers, and Red Team practitioners collect and analyze publicly available network and domain information.

It brings several reconnaissance capabilities together in one CLI tool.

## Features

| Module | Description |
|---|---|
| DNS Intelligence | Retrieve A, AAAA, MX, NS, TXT and CNAME records. |
| Domain Intelligence | Gather registrar, registration dates, expiration dates, domain status and nameservers. |
| Subdomain Discovery | Discover subdomains through passive Certificate Transparency sources and check discovered hosts over HTTP. |
| IP Intelligence | Retrieve geolocation, ISP, organization, ASN, timezone and reverse DNS information. |
| Port Scanner | Scan TCP ports and identify running services and versions using Nmap. |

## Requirements

- Python 3.10 or later
- Nmap (required for the port scanning module)

## Installation

Clone the repository:

```bash
git clone <REPOSITORY_URL>
cd NetReco
```

Create and activate a virtual environment:

```bash
python -m venv venv
source venv/bin/activate
```

Install NetReco:

```bash
pip install .
```

On Windows, activate the virtual environment with:

```powershell
venv\Scripts\activate
```

Then install:

```powershell
pip install .
```

Make sure Nmap is installed and accessible through your system PATH before using the port scanner.

## Usage

Display available commands:

```bash
netreco --help
```

### Version

```bash
netreco version
```

### DNS Intelligence

Retrieve DNS records:

```bash
netreco dns example.com
```

Supported record types:

- A
- AAAA
- MX
- NS
- TXT
- CNAME

### Domain Intelligence

Retrieve domain registration information:

```bash
netreco domain example.com
```

### Subdomain Discovery

Discover subdomains using passive Certificate Transparency sources:

```bash
netreco subdomain example.com
```

Discovered subdomains are also checked over HTTP. A discovered hostname is not necessarily active or reachable.

### IP Intelligence

Analyze an IP address:

```bash
netreco ip 8.8.8.8
```

You can also provide a domain:

```bash
netreco ip example.com
```

### Port Scanner

Scan a target:

```bash
netreco portscan 127.0.0.1
```

Scan selected ports:

```bash
netreco portscan 127.0.0.1 -p 22,80,443
```

Scan a port range:

```bash
netreco portscan 127.0.0.1 -p 1-1000
```

Scan all TCP ports:

```bash
netreco portscan 127.0.0.1 -fs
```

Set Nmap timing template:

```bash
netreco portscan 127.0.0.1 -T 4
```

Skip host discovery:

```bash
netreco portscan 127.0.0.1 -Pn
```

Save scan results as JSON:

```bash
netreco portscan 127.0.0.1 -o report.json
```

## Testing

Run the test suite:

```bash
python -m pytest -v
```

## Legal Disclaimer

NetReco is intended for educational purposes and authorized security testing.

Users are responsible for ensuring they have permission to perform reconnaissance and scanning activities against their targets.

Do not use this tool against systems or networks without proper authorization.

The developers assume no responsibility for misuse or damage caused by this software.

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.
