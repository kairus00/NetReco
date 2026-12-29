<pre align="center">
 _   _      _   ____
| \ | | ___| |_|  _ \ ___  ___ ___
|  \| |/ _ \ __| |_) / _ \/ __/ _ \
| |\  |  __/ |_|  _ &lt;  __/ (_| (_) |
|_| \_|\___|\__|_| \_\___|\___\___/
</pre>

<div align="center">

### Network Reconnaissance Toolkit

**Discover. Analyze. Map.**

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <img src="https://img.shields.io/badge/Version-0.1.0-blue?style=for-the-badge">
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge">
  <img src="https://img.shields.io/badge/Platform-Linux-lightgrey?style=for-the-badge">
</p>

<p align="center">
  <a href="https://github.com/kairus00/NetReco/stargazers">
    <img src="https://img.shields.io/github/stars/kairus00/NetReco?style=flat-square&color=gold">
  </a>
  <a href="https://github.com/kairus00/NetReco/network/members">
    <img src="https://img.shields.io/github/forks/kairus00/NetReco?style=flat-square">
  </a>
</p>

*A lightweight Python-based network reconnaissance toolkit built for security researchers, penetration testers, and Red Team practitioners.*

[Overview](#overview) · [Features](#features) · [Modules](#modules) · [Installation](#installation) · [Usage](#usage) · [Project Structure](#project-structure) · [Architecture](#architecture) · [Legal Disclaimer](#legal-disclaimer)

</div>

---

## ⚠️ Legal Disclaimer

> **NetReco is intended for educational purposes and authorized security testing only.**
>
> Users are responsible for ensuring they have appropriate authorization before conducting reconnaissance or scanning activities.
>
> The author and contributors are not responsible for misuse, unauthorized access, damage, or illegal activities involving this software.
>
> Only use NetReco against systems and infrastructure you own or have explicit permission to assess.

---

## 🧭 Overview

**NetReco** is a command-line network reconnaissance toolkit designed to simplify the initial information-gathering phase of security assessments.

It combines multiple reconnaissance capabilities into a single, easy-to-use CLI, helping security professionals collect and analyze information about domains, IP addresses, DNS infrastructure, subdomains, and open network ports.

Built with Python, NetReco focuses on simplicity, modularity, and practical usability.

Whether you are performing initial reconnaissance, preparing for a penetration test, or exploring network infrastructure, NetReco provides a convenient starting point.

---

## ✨ Features

- **DNS Intelligence** — Retrieve and inspect common DNS records.
- **Domain Intelligence** — Gather domain registration and WHOIS-related information.
- **Subdomain Discovery** — Discover subdomains through passive Certificate Transparency sources.
- **IP Intelligence** — Collect IP geolocation, ASN, ISP, organization, and reverse DNS information.
- **Port Scanner** — Identify open TCP ports and detect running services and versions using Nmap.
- **JSON Reporting** — Export port scanning results into structured JSON reports.
- **Interactive CLI** — Clean terminal interface powered by Typer and Rich.
- **Modular Architecture** — Independent modules designed for easier maintenance and future development.

---

## 🔍 Modules

| Module | Command | Description |
|---|---|---|
| DNS Intelligence | `dns` | Retrieves A, AAAA, MX, NS, TXT, and CNAME records. |
| Domain Intelligence | `domain` | Collects domain registration information, registrar, dates, status, and nameservers. |
| Subdomain Discovery | `subdomain` | Discovers subdomains using passive Certificate Transparency sources and checks HTTP availability. |
| IP Intelligence | `ip` | Retrieves geolocation, ISP, organization, ASN, timezone, and reverse DNS information. |
| Port Scanner | `portscan` | Scans TCP ports and identifies services and versions using Nmap. |

---

## 🛠️ Tech Stack

| Technology | Purpose |
|---|---|
| Python 3.10+ | Core programming language |
| Typer | CLI command structure |
| Rich | Terminal output and formatting |
| Requests | HTTP requests and API communication |
| dnspython | DNS record resolution |
| Nmap | TCP port scanning and service detection |
| Pytest | Automated testing |

---

## 📦 Installation

### Prerequisites

Before installing NetReco, make sure you have:

- Python 3.10 or newer
- pip package manager
- Nmap (required for the port scanning module)

### 1. Install Nmap

Nmap is required for the port scanning module.

**Ubuntu / Debian:**

```bash
sudo apt update
sudo apt install nmap
```

Verify installation:

```bash
nmap --version
```

### 2. Clone the Repository

```bash
git clone https://github.com/kairus00/NetReco.git
cd NetReco
```

### 3. Create a Virtual Environment

**Linux / macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

**Windows (PowerShell):**

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
```

### 4. Install NetReco

```bash
pip install .
```

### 5. Verify Installation

```bash
netreco --help
```

Check the installed version:

```bash
netreco version
```

---

## 🚀 Usage

NetReco provides a straightforward command-line interface.

### General Help

```bash
netreco --help
```

### DNS Intelligence

Retrieve DNS records for a domain:

```bash
netreco dns example.com
```

### Domain Intelligence

Gather domain registration information:

```bash
netreco domain example.com
```

### Subdomain Discovery

Discover subdomains through passive sources:

```bash
netreco subdomain example.com
```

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

Scan a target using the default scan configuration:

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

Perform a full TCP port scan:

```bash
netreco portscan 127.0.0.1 -fs
```

Set the Nmap timing template:

```bash
netreco portscan 127.0.0.1 -T 4
```

Skip host discovery:

```bash
netreco portscan 127.0.0.1 -Pn
```

Export scan results to JSON:

```bash
netreco portscan 127.0.0.1 -o report.json
```

For all available options:

```bash
netreco portscan --help
```

---

## 📁 Project Structure

```text
NetReco/
│
├── netreco/
│   ├── core/
│   │   ├── __init__.py
│   │   └── banner.py
│   │
│   ├── modules/
│   │   ├── __init__.py
│   │   ├── dns.py
│   │   ├── domain.py
│   │   ├── ip.py
│   │   ├── port_scanner.py
│   │   └── subdomain.py
│   │
│   ├── __init__.py
│   ├── __main__.py
│   └── main.py
│
├── reports/
│   ├── custom_scan.json
│   ├── full_scan.json
│   └── portscan.json
│
├── tests/
│   ├── test_dns.py
│   ├── test_domain.py
│   ├── test_ip.py
│   ├── test_port_scanner.py
│   └── test_subdomain.py
│
├── .gitignore
├── LICENSE
├── README.md
├── pyproject.toml
└── requirements-dev.txt
```

---

## 🏗️ Architecture

NetReco follows a modular architecture where each reconnaissance capability is implemented independently.

```text
                   ┌─────────────────────────┐
                   │       USER / CLI        │
                   │        netreco          │
                   └────────────┬────────────┘
                                │
                   ┌────────────▼────────────┐
                   │       MAIN CLI          │
                   │        main.py          │
                   └────────────┬────────────┘
                                │
         ┌──────────────┬───────┼────────┬──────────────┐
         │              │       │        │              │
         ▼              ▼       ▼        ▼              ▼
     ┌───────┐      ┌───────┐ ┌──────┐ ┌───────┐   ┌──────────┐
     │  DNS  │      │Domain │ │Sub-  │ │  IP   │   │   Port   │
     │Module │      │Module │ │domain│ │Module │   │ Scanner  │
     └───┬───┘      └───┬───┘ └──┬───┘ └───┬───┘   └────┬─────┘
         │              │        │         │            │
         ▼              ▼        ▼         ▼            ▼
      DNS Data      Domain    Passive   IP Data       Nmap
                    Data      Sources   Sources      Results
         │              │        │         │            │
         └──────────────┴────────┴─────────┴────────────┘
                                │
                   ┌────────────▼────────────┐
                   │    TERMINAL OUTPUT      │
                   │      JSON REPORTS       │
                   └─────────────────────────┘
```

Each module can be used independently through its corresponding CLI command.

---

## 🧪 Testing

NetReco uses Pytest for automated testing.

Install development dependencies:

```bash
pip install -r requirements-dev.txt
```

Run the test suite:

```bash
python -m pytest -v
```

---

## 🤝 Contributing

Contributions, bug reports, and suggestions are welcome.

To contribute:

1. Fork the repository.
2. Create a feature branch:

```bash
git checkout -b feature/your-feature-name
```

3. Commit your changes:

```bash
git commit -m "feat: describe your changes"
```

4. Push your branch:

```bash
git push origin feature/your-feature-name
```

5. Open a Pull Request.

---

## 📄 License

NetReco is distributed under the **MIT License**.

See the [LICENSE](LICENSE) file for more information.

---

<div align="center">

**NetReco — Discover. Analyze. Map.**

Developed by **Kairus (Emil Huseynov)**

[GitHub Repository](https://github.com/kairus00/NetReco)

</div>
