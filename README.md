# Bastion — Unified Security Operations Platform

A unified cybersecurity operations platform that fuses two mini-projects into one
major application:

- **CyberShield** — identity, cryptography and core web-security toolkit
  (password analysis/generation, hashing, encoding, port scanning, security
  headers, phishing detection, IP lookup)
- **NexGuard** — network defence & threat-intelligence suite
  (DNS analysis, SSL/TLS inspection, subdomain reconnaissance, vulnerability
  scanning, domain intelligence, IOC analysis, and a unified security audit)

**15 tools · 4 suites · 1 command centre**, wrapped in a restrained editorial
design system — deep security navy, slate surfaces, monospace data output, no
neon, no matrix rain, no dashboard-widget clichés.

---

## Suites & Tools

| Suite | Tools | Origin |
|---|---|---|
| **Overview** | Platform, Suites reference | — |
| **Identity & Cryptography** | Password Analyzer, Password Generator, Hash Generator, Encoder/Decoder | CyberShield |
| **Network Defence** | Port Scanner, DNS Lookup, SSL/TLS Analyzer, Subdomain Enumeration, IP Lookup | CyberShield + NexGuard |
| **Web & Threat Intel** | Security Headers, Phishing Detector, Vulnerability Scanner, Domain Intelligence, IOC Analyzer | CyberShield + NexGuard |
| **Command Centre** | Unified Security Audit (weighted 0–100 score + recommendations) | NexGuard |

## Architecture

```
app.py                     Thin entry point (gunicorn target: app:app)
cybershield/
├── app_factory.py         Flask factory, blueprints, security headers, error handlers
├── config.py              Timeouts & rate-limit configuration
├── utils.py               Rate limiting, SSRF guards, request validation
├── services/              Pure business logic (no Flask objects)
│   ├── password.py        Strength analysis (HIBP k-anonymity) + CSPRNG generation
│   ├── crypto.py          Hashing + 9 encoding methods
│   ├── network.py         Port scan, DNS-over-HTTPS, TLS analysis, CT-log recon, IP intel
│   ├── websec.py          Headers audit, phishing heuristics, vuln scan, RDAP, IOC extraction
│   └── audit.py           Orchestrator: fuses 6 suites into one weighted score
└── routes/                Thin HTTP adapters (blueprints)
    ├── identity.py        /api/password-*, /api/hash-*, /api/encode-decode
    ├── network.py         /api/port-scan, /api/dns-lookup, /api/ssl-analyze, /api/subdomain-enum, /api/ip-lookup
    ├── websec.py          /api/security-headers, /api/phishing-check, /api/vuln-scan, /api/domain-intel, /api/ioc-analyzer
    └── audit.py           /api/security-audit, /api/recent-audits, /api/health, /api/tools
templates/
├── base.html              Editorial shell: topbar, left rail, tool pages
└── index.html             Platform overview + all 15 tool sections
static/
├── css/main.css           Restrained editorial design system (light + dark)
└── js/                    app.js shell + tools.js runners
```

All original CyberShield API endpoints keep their exact paths, methods and
payloads — existing integrations keep working.

## Running locally

```bash
pip install -r requirements.txt
python app.py            # http://localhost:5000
```

## Deploying (Render)

The repo ships `render.yaml` + `Procfile` — create a Web Service from the repo
and Render deploys automatically with `gunicorn app:app`.

## Security notes

- **SSRF protection**: port scanning, header checks, vuln scans and TLS analysis
  refuse private/loopback/reserved targets.
- **Rate limiting**: per-IP sliding-window limits on recon-heavy endpoints
  (configurable via `PORT_SCAN_RPM`, `HEADERS_RPM`, `RECON_RPM`, `AUDIT_RPM`).
- **Dogfooding**: the app's own responses carry the security headers its
  auditor checks for (CSP, HSTS, X-Frame-Options, …).
- **Passive recon only**: subdomain enumeration uses public Certificate
  Transparency logs; the vulnerability scanner sends no exploit payloads.
  Only scan targets you own or are authorised to assess.

## External data sources (no API keys required)

| Feature | Source |
|---|---|
| Breach check | HaveIBeenPwned range API (k-anonymity) |
| IP geolocation | ip-api.com |
| DNS records | Cloudflare DNS-over-HTTPS |
| Subdomains | crt.sh (Certificate Transparency) |
| Domain intel | RDAP (rdap.org) |

## License

MIT
