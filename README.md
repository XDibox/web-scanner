# Web Vulnerability Scanner

A Python web vulnerability scanner that crawls a target, discovers forms and URL parameters, and tests them for common vulnerabilities. No external dependencies beyond `colorama`.

> **Legal notice:** Only use this tool against systems you own or have explicit written permission to test.

Built as a cybersecurity portfolio project demonstrating knowledge of OWASP Top 10 vulnerabilities and offensive web security techniques.

---

## Detection Capabilities

| Check | Technique | Severity |
|-------|-----------|----------|
| **LFI** | Injects path traversal payloads, looks for `/etc/passwd` signatures | HIGH |
| **SQLi** | Injects quote/boolean payloads, detects database error messages | CRITICAL |
| **XSS** | Injects script tags, checks if payload is reflected unescaped | HIGH |
| **Missing Headers** | Checks CSP, HSTS, X-Frame-Options, X-Content-Type-Options, etc. | LOW–MEDIUM |
| **Sensitive Files** | Probes for `.env`, `.git/HEAD`, `wp-config.php`, SQL dumps, backups | LOW–CRITICAL |
| **Info Disclosure** | Detects `Server` and `X-Powered-By` version leaks | LOW |

---

## Architecture

```
web-scanner/
├── scanner.py         # Entry point, orchestration, CLI
├── config.py          # Payloads, wordlists, thresholds
├── core/
│   ├── requester.py   # HTTP client with delay, proxy, timeout
│   ├── crawler.py     # HTML parser — discovers URLs, forms, parameters
│   └── reporter.py    # Color output + JSON export
└── checks/
    ├── __init__.py    # Finding dataclass
    ├── lfi.py         # Local File Inclusion
    ├── sqli.py        # SQL Injection (error-based)
    ├── xss.py         # Reflected XSS
    ├── headers.py     # Security header analysis
    └── sensitive.py   # Sensitive file discovery
```

---

## Installation

```bash
git clone https://github.com/XDibox/web-scanner.git
cd web-scanner

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## Usage

```bash
# Full scan (crawl + all checks)
python3 scanner.py http://target.local

# Only check headers and sensitive files (no injection)
python3 scanner.py http://target.local --checks headers,sensitive

# Scan through Burp Suite proxy
python3 scanner.py http://target.local --proxy http://127.0.0.1:8080

# Skip crawling, only test the root URL
python3 scanner.py http://target.local --skip-crawl

# Export findings to JSON
python3 scanner.py http://target.local --output report.json

# Adjust crawl depth and speed
python3 scanner.py http://target.local --depth 3 --max-urls 100 --delay 0.5
```

---

## Sample Output

```
╔══════════════════════════════════════════════════╗
║   Web Vulnerability Scanner                      ║
║   LFI · SQLi · XSS · Headers · Sensitive Files   ║
╚══════════════════════════════════════════════════╝

[*] Checking security headers on http://target.local
[*] Probing for sensitive files
[*] Crawling http://target.local (depth=2, max=50 URLs)
[*] Found 12 URLs, 4 with parameters, 2 forms
[*] SQLi → http://target.local/search?q=test (['q'])

════════════════════════════════════════════════════════════════
  SCAN REPORT  |  http://target.local

  SEVERITY SUMMARY
  CRITICAL    ████░░░░░░░░░░░░░░░░░░░░░░░░░░    1
  HIGH        ████████░░░░░░░░░░░░░░░░░░░░░░    2
  MEDIUM      ████████████░░░░░░░░░░░░░░░░░░    3

  FINDINGS

  [CRITICAL] SQLi
  URL       : http://target.local/search?q=test
  Parameter : q
  Payload   : '
  Evidence  : you have an error in your sql syntax
  Details   : SQL Injection in parameter "q". Database error leaked.
  Fix       : Use parameterized queries / prepared statements.
```

---

## Recommended Test Targets

Practice on intentionally vulnerable applications:

- [DVWA](https://github.com/digininja/DVWA) — Damn Vulnerable Web Application
- [WebGoat](https://github.com/WebGoat/WebGoat) — OWASP WebGoat
- [HackTheBox](https://www.hackthebox.com) — Web challenges
- [TryHackMe](https://tryhackme.com) — Guided web rooms

---

## License

MIT License — see [LICENSE](LICENSE) for details.
