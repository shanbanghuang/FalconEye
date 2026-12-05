# FalconEye — Semi-automated Web Vulnerability Scanner

[![Tests](https://github.com/shanbanghuang/FalconEye/actions/workflows/tests.yml/badge.svg)](https://github.com/shanbanghuang/FalconEye/actions/workflows/tests.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-2563eb.svg)](https://www.python.org/)
[![License MIT](https://img.shields.io/badge/License-MIT-16a34a.svg)](LICENSE)

A complete, ready-to-use semi-automated **web vulnerability scanner** plus a self-contained vulnerable lab, pure Python. Covers **19 classes** of common web vulnerabilities — XSS, SQL Injection, Command Injection, SSRF, SSTI, XXE, CORS misconfiguration, CSRF, JSONP leakage, open redirect, file upload, path traversal / LFI — with Markdown/HTML reports, authenticated scanning, and 28 unit tests. For authorized security testing, CTF practice, and SRC report assistance.

## Quick Start

> First time? See [INSTALL.md](INSTALL.md) for a step-by-step setup guide.

```bash
# 1. Set up environment (creates venv + installs deps)
python run.py setup

# 2. Launch the built-in vulnerable lab
python run.py lab            # listens on http://127.0.0.1:5000

# 3. Scan any target
python run.py scan http://example.com --all

# 4. One-shot demo (launch lab -> full scan -> reports)
python run.py demo
```

> Requires Python 3.8+, no other system dependencies (no Docker / admin rights needed).

## Detection Capabilities (19 types)

XSS · SQL injection (sqlmap) · command injection · SSRF · path traversal/LFI · RFI · file upload · auto form discovery · subdomain enumeration · sensitive files · security headers · directory listing · tech fingerprint · open redirect · SSTI · CORS misconfiguration · missing CSRF · XXE · JSONP leak

## Authenticated Scanning

Pass a session cookie or custom headers to scan targets that require login:

```bash
# With a session cookie
python run.py scan "http://target/user?id=1" --sqli --cookie "sessionid=abc123"

# With arbitrary headers (repeatable)
python falconeye/falconeye.py -u "http://target/api" --all \
    -H "Authorization: Bearer xxx" -H "X-API-Key: yyy"
```

## Architecture

```mermaid
flowchart TB
    subgraph Entry
        CLI["CLI entry: falconeye.py / launcher.py"]
    end
    subgraph Passive
        P["passive.py<br>headers / sensitive files / listing / fingerprint"]
        R["recon.py<br>directory brute / subdomain"]
    end
    subgraph Injection
        I1["XSS / SQLi / command injection"]
        I2["SSRF / traversal / RFI"]
        I3["SSTI / XXE"]
        I4["open redirect / CORS / CSRF / JSONP"]
    end
    subgraph Output
        F["Finding (unified data structure)"]
        REP["report.py<br>Markdown + HTML"]
    end
    CLI --> P & R & I1 & I2 & I3 & I4
    P --> F
    R --> F
    I1 --> F
    I2 --> F
    I3 --> F
    I4 --> F
    F --> REP
```

## Project Layout

```
security-lab/
├── run.py                # one-shot entry (setup/lab/scan/demo)
├── README.md             # this project overview (中文)
├── README_EN.md          # English version
├── LICENSE               # MIT
├── falconeye/            # the scanner
│   ├── falconeye.py      #   CLI entry
│   ├── modules/          #   detection modules
│   ├── tests/            #   unit tests (unittest)
│   └── wordlists/        #   built-in wordlists
├── lab/                  # vulnerable lab (20 vuln endpoints, port 5000)
└── lab_fixed/            # fixed lab (demonstrates scan->fix->rescan loop)
```

## Running Tests

```bash
cd falconeye
python -m unittest discover -s tests -v
```

## Docs

- Scanner README: [falconeye/README.md](falconeye/README.md)
- Usage: [falconeye/USAGE.md](falconeye/USAGE.md)
- Showcase page: [falconeye/docs/showcase.html](falconeye/docs/showcase.html)

## Compliance

This tool is for testing targets you have explicit authorization for only. Scanning or testing systems without authorization is illegal (Criminal Law Art. 285). Always respect the target's bug bounty program and scope.
