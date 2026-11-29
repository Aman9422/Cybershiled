"""Network defence services — NexGuard suite.

Port scanner (CyberShield legacy) plus DNS lookup, SSL/TLS analysis,
passive subdomain enumeration and IP geolocation (NexGuard).
"""

import datetime
import socket
import ssl

import requests

from ..config import NETWORK_TIMEOUT_SECONDS, PORT_SCAN_TIMEOUT_SECONDS
from ..utils import resolve_public_ipv4

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    587: "SMTP-TLS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    9200: "Elasticsearch", 27017: "MongoDB",
}


# ──────────────────────────────────────────────
# Port scanner
# ──────────────────────────────────────────────
def scan_ports(target):
    target_ip, err = resolve_public_ipv4(target)
    if err:
        raise ValueError(err)
    open_ports = []
    closed_count = 0

    for port, service in COMMON_PORTS.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(PORT_SCAN_TIMEOUT_SECONDS)
            if sock.connect_ex((target_ip, port)) == 0:
                banner = ""
                try:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = sock.recv(100).decode("utf-8", errors="ignore").strip()[:80]
                except OSError:
                    banner = ""
                open_ports.append(
                    {"port": port, "service": service, "status": "Open", "banner": banner}
                )
            else:
                closed_count += 1
        except OSError:
            closed_count += 1
        finally:
            sock.close()

    return {
        "target": target,
        "ip": target_ip,
        "open_ports": open_ports,
        "open_count": len(open_ports),
        "closed_count": closed_count,
        "total_scanned": len(COMMON_PORTS),
    }


# ──────────────────────────────────────────────
# DNS lookup (DNS-over-HTTPS via Cloudflare — no extra dependency)
# ──────────────────────────────────────────────
_DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}


def _doh_query(name, rtype):
    resp = requests.get(
        "https://cloudflare-dns.com/dns-query",
        params={"name": name, "type": rtype},
        headers={"accept": "application/dns-json"},
        timeout=NETWORK_TIMEOUT_SECONDS,
    )
    resp.raise_for_status()
    return resp.json()


def dns_lookup(domain):
    domain = (domain or "").strip().rstrip(".")
    if not domain:
        raise ValueError("Domain is required")
    if "://" in domain or "/" in domain or " " in domain:
        raise ValueError("Enter a bare domain name, e.g. example.com")

    records = {}
    dnssec_validated = False
    warnings = []

    for rtype in _DNS_TYPES:
        try:
            data = _doh_query(domain, rtype)
        except requests.RequestException:
            warnings.append(f"Could not query {rtype} records")
            continue
        if data.get("AD"):
            dnssec_validated = True
        answers = data.get("Answer") or []
        records[rtype] = [
            {"value": a.get("data", ""), "ttl": a.get("TTL")}
            for a in answers
        ]

    if not any(records.values()):
        warnings.append("No DNS records returned — domain may not exist or may block DoH")

    if not records.get("A") and not records.get("AAAA"):
        warnings.append("No A/AAAA records — host has no web address")

    # SPF / DMARC quick posture hints
    txt_records = " ".join(r["value"] for r in records.get("TXT", []))
    has_spf = "v=spf1" in txt_records
    try:
        dmarc = _doh_query(f"_dmarc.{domain}", "TXT")
        has_dmarc = bool(dmarc.get("Answer"))
    except requests.RequestException:
        has_dmarc = False

    return {
        "domain": domain,
        "records": records,
        "dnssec_validated": dnssec_validated,
        "has_spf": has_spf,
        "has_dmarc": has_dmarc,
        "warnings": warnings,
    }


# ──────────────────────────────────────────────
# SSL / TLS certificate analyser (stdlib only)
# ──────────────────────────────────────────────
def _parse_cert_date(value):
    # e.g. "Nov 29 06:00:00 2025 GMT" (day may be space-padded)
    return datetime.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")


def _flatten_name(name_tuple):
    return ", ".join(
        f"{k}={v}" for rdn in name_tuple for k, v in rdn
    )


def analyze_ssl(host, port=443):
    host = (host or "").strip()
    if not host:
        raise ValueError("Host is required")
    if "://" in host:
        host = host.split("://", 1)[1].split("/", 1)[0]
    host = host.split(":", 1)[0]
    if not host:
        raise ValueError("Host is required")

    # SSRF guard: never open TLS to internal addresses
    resolve_public_ipv4(host)

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=NETWORK_TIMEOUT_SECONDS) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                tls_version = ssock.version()
    except ssl.SSLCertVerificationError as exc:
        raise ValueError(f"Certificate verification failed: {exc.reason}") from exc
    except (socket.gaierror, ConnectionRefusedError, TimeoutError, OSError) as exc:
        raise ValueError(f"Could not connect to {host}:{port} — {exc}") from exc

    if not cert:
        raise ValueError("Server did not present a certificate")

    not_before = _parse_cert_date(cert["notBefore"])
    not_after = _parse_cert_date(cert["notAfter"])
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    days_remaining = (not_after - now).days
    expired = days_remaining < 0

    subject = _flatten_name(cert.get("subject", ()))
    issuer = _flatten_name(cert.get("issuer", ()))
    self_signed = subject == issuer and bool(subject)

    sans = [v for kind, v in cert.get("subjectAltName", ()) if kind == "DNS"]
    host_covered = host in sans or any(
        s.startswith("*.") and host.endswith(s[1:]) for s in sans
    )

    cipher_name = cipher[0] if cipher else ""
    weak_cipher = any(t in cipher_name.upper() for t in ("RC4", "DES", "MD5", "NULL", "EXPORT", "anon"))
    strong_cipher = any(t in cipher_name.upper() for t in ("AESGCM", "CHACHA20", "AES"))

    checks = [
        {
            "name": "Certificate not expired",
            "status": "fail" if expired else "pass",
            "detail": f"Expired {abs(days_remaining)} days ago" if expired else f"{days_remaining} days remaining",
        },
        {
            "name": "Certificate validity window",
            "status": "fail" if days_remaining < 7 else ("warn" if days_remaining < 30 else "pass"),
            "detail": f"Expires in {days_remaining} days" if days_remaining >= 0 else "Already expired",
        },
        {
            "name": "Not self-signed",
            "status": "fail" if self_signed else "pass",
            "detail": "Issuer equals subject (self-signed)" if self_signed else f"Issued by {issuer}",
        },
        {
            "name": "Hostname covered by SAN",
            "status": "pass" if host_covered else "warn",
            "detail": f"{len(sans)} SAN entries" + ("" if host_covered else f" — {host} not listed"),
        },
        {
            "name": "Modern TLS version",
            "status": "fail" if tls_version in ("TLSv1", "TLSv1.1") else ("warn" if tls_version == "TLSv1.2" else "pass"),
            "detail": f"Negotiated {tls_version}",
        },
        {
            "name": "Strong cipher suite",
            "status": "fail" if weak_cipher else ("pass" if strong_cipher else "warn"),
            "detail": cipher_name or "Unknown cipher",
        },
    ]

    score = 100
    for c in checks:
        score -= {"fail": 25, "warn": 10, "pass": 0}[c["status"]]
    score = max(score, 0)

    return {
        "host": host,
        "port": port,
        "tls_version": tls_version,
        "cipher": cipher_name,
        "certificate": {
            "subject": subject,
            "issuer": issuer,
            "not_before": cert["notBefore"],
            "not_after": cert["notAfter"],
            "days_remaining": days_remaining,
            "expired": expired,
            "self_signed": self_signed,
            "serial": cert.get("serialNumber", ""),
            "sans": sans,
        },
        "checks": checks,
        "score": score,
    }


# ──────────────────────────────────────────────
# Passive subdomain enumeration (crt.sh certificate transparency)
# ──────────────────────────────────────────────
def enumerate_subdomains(domain):
    domain = (domain or "").strip().lstrip("*.").rstrip(".")
    if not domain:
        raise ValueError("Domain is required")
    if "://" in domain or "/" in domain or " " in domain:
        raise ValueError("Enter a bare domain name, e.g. example.com")

    try:
        resp = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=NETWORK_TIMEOUT_SECONDS,
        )
        resp.raise_for_status()
        entries = resp.json()
    except (requests.RequestException, ValueError) as exc:
        raise ValueError(
            "Subdomain enumeration failed — crt.sh may be unavailable or rate-limiting. Try again shortly."
        ) from exc

    found = set()
    for entry in entries:
        for name in (entry.get("name_value") or "").splitlines():
            name = name.strip().lstrip("*.").lower()
            if name.endswith(domain) and name != domain:
                found.add(name)

    subdomains = sorted(found)
    return {
        "domain": domain,
        "count": len(subdomains),
        "subdomains": subdomains,
        "source": "crt.sh (Certificate Transparency logs)",
    }


# ──────────────────────────────────────────────
# IP geolocation lookup
# ──────────────────────────────────────────────
def ip_lookup(ip):
    import ipaddress

    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError("Invalid IP address")

    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,"
            f"countryCode,region,regionName,city,zip,lat,lon,timezone,"
            f"isp,org,as,query,mobile,proxy,hosting",
            timeout=NETWORK_TIMEOUT_SECONDS,
        )
        result = r.json()
        if result.get("status") == "fail":
            raise ValueError(result.get("message", "Lookup failed"))
        return result
    except requests.RequestException as exc:
        raise ValueError("Could not complete IP lookup") from exc
