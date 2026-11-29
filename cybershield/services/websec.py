"""Web security + threat-intelligence services — NexGuard suite.

Security headers audit + phishing heuristics (CyberShield legacy) plus
vulnerability scanner, domain intelligence (RDAP) and IOC analysis (NexGuard).
"""

import datetime
import math
import re
import urllib.parse

import requests

from ..config import NETWORK_TIMEOUT_SECONDS
from ..utils import normalize_url, resolve_public_ipv4

# ──────────────────────────────────────────────
# Security headers audit
# ──────────────────────────────────────────────
HEADERS_INFO = {
    "Strict-Transport-Security": {
        "desc": "Enforces HTTPS connections to the server",
        "severity": "high", "weight": 15,
    },
    "Content-Security-Policy": {
        "desc": "Prevents XSS, clickjacking, and code injection",
        "severity": "high", "weight": 15,
    },
    "X-Frame-Options": {
        "desc": "Prevents clickjacking via framing",
        "severity": "medium", "weight": 10,
    },
    "X-Content-Type-Options": {
        "desc": "Prevents MIME-type sniffing",
        "severity": "medium", "weight": 10,
    },
    "Referrer-Policy": {
        "desc": "Controls referrer information leakage",
        "severity": "medium", "weight": 10,
    },
    "Permissions-Policy": {
        "desc": "Controls browser feature permissions",
        "severity": "medium", "weight": 10,
    },
    "X-XSS-Protection": {
        "desc": "Legacy XSS filter (deprecated but still useful)",
        "severity": "low", "weight": 5,
    },
    "X-Permitted-Cross-Domain-Policies": {
        "desc": "Restricts cross-domain policy files",
        "severity": "low", "weight": 5,
    },
    "Cross-Origin-Opener-Policy": {
        "desc": "Isolates browsing context",
        "severity": "medium", "weight": 10,
    },
    "Cross-Origin-Resource-Policy": {
        "desc": "Blocks cross-origin resource loading",
        "severity": "medium", "weight": 10,
    },
}


def _grade_for(pct):
    if pct >= 90:
        return "A+"
    if pct >= 80:
        return "A"
    if pct >= 70:
        return "B"
    if pct >= 55:
        return "C"
    if pct >= 40:
        return "D"
    return "F"


def check_security_headers(raw_url):
    url, error = normalize_url(raw_url)
    if error:
        raise ValueError(error)
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    resolve_public_ipv4(host)  # SSRF guard

    try:
        resp = requests.get(
            url, timeout=NETWORK_TIMEOUT_SECONDS,
            allow_redirects=False, verify=True,
        )
    except requests.exceptions.SSLError as exc:
        raise ValueError("SSL certificate verification failed") from exc
    except requests.exceptions.ConnectionError as exc:
        raise ValueError("Could not connect to the server") from exc
    except requests.exceptions.Timeout as exc:
        raise ValueError("Request timed out") from exc
    except requests.RequestException as exc:
        raise ValueError("Unable to fetch headers for the requested URL") from exc

    headers = dict(resp.headers)
    results = []
    total_weight = sum(h["weight"] for h in HEADERS_INFO.values())
    earned = 0

    for header, info in HEADERS_INFO.items():
        present = any(h.lower() == header.lower() for h in headers)
        value = "Not Set"
        if present:
            for h in headers:
                if h.lower() == header.lower():
                    value = headers[h]
                    break
            earned += info["weight"]
        results.append({
            "header": header,
            "present": present,
            "value": value,
            "description": info["desc"],
            "severity": info["severity"],
        })

    pct = (earned / total_weight) * 100 if total_weight else 0
    return {
        "url": url,
        "status_code": resp.status_code,
        "results": results,
        "score": round(pct),
        "grade": _grade_for(pct),
        "server": headers.get("Server", "Hidden"),
        "powered_by": headers.get("X-Powered-By", "Hidden"),
    }


# ──────────────────────────────────────────────
# Phishing URL detector (heuristic engine)
# ──────────────────────────────────────────────
def check_phishing(url):
    url = (url or "").strip()
    if not url:
        raise ValueError("URL is required")

    parsed = urllib.parse.urlparse(url if "://" in url else "http://" + url)
    domain = parsed.netloc or parsed.path.split("/")[0]
    path = parsed.path

    indicators = []
    risk = 0

    def add(test, level, pts):
        nonlocal risk
        indicators.append({"test": test, "risk": level, "pts": pts})
        risk += pts

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain.split(":")[0]):
        add("IP address used instead of domain name", "High", 20)

    sus_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top",
                ".click", ".link", ".buzz", ".surf", ".rest", ".fit"]
    if any(domain.lower().endswith(t) for t in sus_tlds):
        add("Suspicious/free top-level domain", "Medium", 12)

    dots = domain.count(".")
    if dots > 3:
        add(f"Excessive subdomains ({dots} levels)", "High", 15)

    if len(domain) > 30:
        add(f"Unusually long domain ({len(domain)} chars)", "Medium", 8)

    keywords = ["login", "signin", "verify", "secure", "account", "update",
                "confirm", "banking", "paypal", "ebay", "amazon", "microsoft",
                "apple", "google", "facebook", "netflix", "support", "helpdesk"]
    found = [k for k in keywords if k in url.lower()]
    if len(found) >= 2:
        add(f"Multiple suspicious keywords: {', '.join(found)}", "High", 18)
    elif found:
        add(f"Suspicious keyword: {', '.join(found)}", "Low", 5)

    if "@" in url:
        add("@ symbol (URL redirect trick)", "Critical", 25)

    if not url.lower().startswith("https"):
        add("Missing HTTPS encryption", "Medium", 10)

    if len(url) > 100:
        add(f"Very long URL ({len(url)} chars)", "Medium", 8)

    hyphens = domain.count("-")
    if hyphens > 2:
        add(f"Multiple hyphens in domain ({hyphens})", "Medium", 10)

    if url.lower().startswith(("data:", "javascript:")):
        add("Data/JavaScript URI scheme", "Critical", 30)

    if "xn--" in domain.lower():
        add("Punycode/Internationalized domain (homograph risk)", "High", 20)

    if "//" in path:
        add("Double slashes in path (redirect trick)", "Low", 5)

    shorteners = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd",
                  "buff.ly", "ow.ly", "rebrand.ly", "bl.ink"]
    if domain.lower() in shorteners:
        add("URL shortener service used", "Medium", 12)

    risk = min(risk, 100)
    if risk >= 70:
        verdict, verdict_color = "High Risk — Likely Phishing", "#e11d48"
    elif risk >= 40:
        verdict, verdict_color = "Medium Risk — Suspicious", "#ea580c"
    elif risk >= 20:
        verdict, verdict_color = "Low Risk — Minor Concerns", "#d97706"
    else:
        verdict, verdict_color = "Minimal Risk — Appears Safe", "#059669"

    return {
        "url": url,
        "domain": domain,
        "risk_score": risk,
        "verdict": verdict,
        "verdict_color": verdict_color,
        "indicators": indicators,
    }


# ──────────────────────────────────────────────
# Vulnerability scanner (passive configuration checks)
# ──────────────────────────────────────────────
def _cookie_flags(resp):
    cookies = resp.headers.get("Set-Cookie", "")
    # requests collapses multiple Set-Cookie headers; split defensively
    raw = []
    for name, value in resp.headers.items():
        if name.lower() == "set-cookie":
            raw.append(value)
    return raw


def scan_vulnerabilities(raw_url):
    url, error = normalize_url(raw_url)
    if error:
        raise ValueError(error)
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    resolve_public_ipv4(host)  # SSRF guard
    origin = f"{parsed.scheme}://{parsed.netloc}"

    checks = []

    def add(name, status, detail, severity):
        checks.append({"name": name, "status": status, "detail": detail, "severity": severity})

    try:
        resp = requests.get(
            url, timeout=NETWORK_TIMEOUT_SECONDS,
            allow_redirects=False, verify=True,
        )
    except requests.exceptions.SSLError as exc:
        raise ValueError("SSL certificate verification failed") from exc
    except requests.exceptions.ConnectionError as exc:
        raise ValueError("Could not connect to the server") from exc
    except requests.exceptions.Timeout as exc:
        raise ValueError("Request timed out") from exc
    except requests.RequestException as exc:
        raise ValueError("Unable to scan the requested URL") from exc

    headers = {k.lower(): v for k, v in resp.headers.items()}

    # 1. HTTPS enforcement
    if parsed.scheme == "https":
        add("HTTPS enforced", "pass", "Site served over HTTPS", "high")
    else:
        add("HTTPS enforced", "fail", "Site served over plain HTTP", "high")

    # 2. HSTS
    if "strict-transport-security" in headers:
        add("HSTS header", "pass", headers["strict-transport-security"][:80], "high")
    else:
        add("HSTS header", "fail", "No Strict-Transport-Security header", "high")

    # 3. Server banner disclosure
    if "server" in headers:
        add("Server banner disclosure", "warn", f"Server header exposes: {headers['server'][:60]}", "low")
    else:
        add("Server banner disclosure", "pass", "Server header hidden", "low")

    # 4. X-Powered-By disclosure
    if "x-powered-by" in headers:
        add("Framework disclosure (X-Powered-By)", "warn", f"Exposes: {headers['x-powered-by'][:60]}", "low")
    else:
        add("Framework disclosure (X-Powered-By)", "pass", "Not exposed", "low")

    # 5. Cookie flags
    set_cookies = _cookie_flags(resp)
    if not set_cookies:
        add("Cookie security flags", "pass", "No cookies set on this response", "medium")
    else:
        joined = " ".join(set_cookies).lower()
        missing = []
        if "secure" not in joined:
            missing.append("Secure")
        if "httponly" not in joined:
            missing.append("HttpOnly")
        if "samesite" not in joined:
            missing.append("SameSite")
        if missing:
            add("Cookie security flags", "warn", f"Missing flags: {', '.join(missing)}", "medium")
        else:
            add("Cookie security flags", "pass", "Secure, HttpOnly and SameSite present", "medium")

    # 6. Open redirect hint (external Location on redirect)
    location = headers.get("location", "")
    if resp.status_code in (301, 302, 303, 307, 308) and location:
        loc_host = urllib.parse.urlparse(location).netloc
        if loc_host and loc_host != parsed.netloc:
            add("Open redirect check", "warn", f"Redirects to external host: {loc_host}", "medium")
        else:
            add("Open redirect check", "pass", "Redirect stays on same host", "medium")
    else:
        add("Open redirect check", "pass", "No redirect on this response", "medium")

    # 7. robots.txt
    try:
        r = requests.get(f"{origin}/robots.txt", timeout=NETWORK_TIMEOUT_SECONDS)
        if r.status_code == 200:
            add("robots.txt present", "pass", "robots.txt is reachable", "low")
        else:
            add("robots.txt present", "warn", f"robots.txt returned HTTP {r.status_code}", "low")
    except requests.RequestException:
        add("robots.txt present", "warn", "Could not fetch robots.txt", "low")

    # 8. security.txt
    try:
        r = requests.get(f"{origin}/.well-known/security.txt", timeout=NETWORK_TIMEOUT_SECONDS)
        if r.status_code == 200:
            add("security.txt present", "pass", "Security contact published", "low")
        else:
            add("security.txt present", "warn", "No security.txt (recommended for disclosure)", "low")
    except requests.RequestException:
        add("security.txt present", "warn", "Could not fetch security.txt", "low")

    # 9. .git exposure
    try:
        r = requests.get(f"{origin}/.git/HEAD", timeout=NETWORK_TIMEOUT_SECONDS)
        if r.status_code == 200 and "ref:" in r.text[:200]:
            add(".git directory exposure", "fail", "/.git/HEAD is publicly accessible — source code leak risk", "critical")
        else:
            add(".git directory exposure", "pass", "/.git/HEAD not accessible", "critical")
    except requests.RequestException:
        add(".git directory exposure", "warn", "Could not verify .git exposure", "critical")

    # 10. Directory listing hint
    body = (resp.text or "")[:20000].lower()
    if "index of /" in body or "directory listing" in body:
        add("Directory listing", "fail", "Page appears to expose a directory listing", "high")
    else:
        add("Directory listing", "pass", "No directory listing detected", "high")

    # 11. Mixed content (https pages loading http resources)
    if parsed.scheme == "https":
        http_refs = re.findall(r'["\'](http://[^"\']+)', resp.text or "")
        http_refs = [u for u in http_refs if "w3.org" not in u]
        if http_refs:
            add("Mixed content", "warn", f"{len(http_refs)} insecure http:// resource(s) referenced", "medium")
        else:
            add("Mixed content", "pass", "No insecure sub-resources detected", "medium")
    else:
        add("Mixed content", "pass", "Not applicable over HTTP", "medium")

    score = 100
    for c in checks:
        score -= {"critical": 20, "high": 12, "medium": 6, "low": 3}[c["severity"]] * (
            1 if c["status"] == "fail" else 0.5 if c["status"] == "warn" else 0
        )
    score = max(round(score), 0)

    return {
        "url": url,
        "status_code": resp.status_code,
        "checks": checks,
        "score": score,
        "grade": _grade_for(score),
        "findings": sum(1 for c in checks if c["status"] != "pass"),
    }


# ──────────────────────────────────────────────
# Domain intelligence (RDAP — no API key required)
# ──────────────────────────────────────────────
def domain_intel(domain):
    domain = (domain or "").strip().rstrip(".").lower()
    if not domain:
        raise ValueError("Domain is required")
    if "://" in domain or "/" in domain or " " in domain:
        raise ValueError("Enter a bare domain name, e.g. example.com")

    try:
        resp = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=NETWORK_TIMEOUT_SECONDS,
            headers={"accept": "application/rdap+json"},
        )
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException as exc:
        raise ValueError("Domain lookup failed — domain may not exist or RDAP is unavailable") from exc

    events = {e.get("eventAction", "").lower(): e.get("eventDate", "") for e in data.get("events", [])}
    registrar = "Unknown"
    for entity in data.get("entities", []):
        if "registrar" in (entity.get("roles") or []):
            vcard = entity.get("vcardArray") or []
            if len(vcard) > 1:
                for item in vcard[1]:
                    if item and item[0] == "fn":
                        registrar = item[3]
                        break
            break

    nameservers = [ns.get("ldhName", "") for ns in data.get("nameservers", [])]
    status = data.get("status", [])

    registered = events.get("registration", "")
    expires = events.get("expiration", "")
    updated = events.get("last changed", "")

    risk_flags = []
    try:
        if registered:
            reg_date = datetime.datetime.fromisoformat(registered.replace("Z", "+00:00"))
            age_days = (datetime.datetime.now(datetime.timezone.utc) - reg_date).days
            if age_days < 30:
                risk_flags.append(f"Newly registered domain ({age_days} days old)")
            if age_days < 365:
                risk_flags.append("Domain is less than 1 year old")
    except ValueError:
        pass
    if any("redacted" in s.lower() or "privacy" in s.lower() for s in status):
        risk_flags.append("Registrant details privacy-protected")

    return {
        "domain": domain,
        "registrar": registrar,
        "registered": registered,
        "expires": expires,
        "updated": updated,
        "status": status,
        "nameservers": nameservers,
        "risk_flags": risk_flags,
    }


# ──────────────────────────────────────────────
# IOC analyser (pure local — extracts indicators from text)
# ──────────────────────────────────────────────
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|info|xyz|top|tk|ml|ga|cf|gq|ru|cn|"
    r"in|us|uk|de|fr|br|au|jp|kr|biz|me|tv|cc|online|site|club|shop|pro|name|"
    r"mobi|asia|eu|su|pw|ovh|click|link|buzz|surf|rest|fit|loan|win|bid|date|"
    r"stream|trade|download|racing|party|review|accountant|work|faith|guru|"
    r"consulting|international|academy|center|systems|technology|solutions)\b",
    re.IGNORECASE,
)
_B64_RE = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")
_SUSPICIOUS_WORDS = [
    "password", "verify", "login", "signin", "urgent", "suspended",
    "confirm", "banking", "wire transfer", "crypto", "wallet", "seed phrase",
    "click here", "act now", "limited time", "invoice", "payment overdue",
]


def _shannon_entropy(s):
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())


def analyze_iocs(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Text is required")

    ips = sorted({m for m in _IPV4_RE.findall(text)
                  if all(int(o) <= 255 for o in m.split("."))})
    urls = sorted(set(_URL_RE.findall(text)))
    emails = sorted(set(_EMAIL_RE.findall(text)))
    hashes = sorted(set(_HASH_RE.findall(text)))
    domains = sorted({d.lower() for d in _DOMAIN_RE.findall(text)})
    b64_blobs = sorted({b for b in _B64_RE.findall(text) if len(b) >= 24})

    indicators = []
    risk = 0

    def add(test, level, pts):
        nonlocal risk
        indicators.append({"test": test, "risk": level, "pts": pts})
        risk += pts

    if ips:
        add(f"{len(ips)} IP address(es) found", "Medium", 10)
    if urls:
        add(f"{len(urls)} URL(s) found", "Low", 5)
    if emails:
        add(f"{len(emails)} email address(es) found", "Low", 5)
    if hashes:
        add(f"{len(hashes)} hash value(s) found (possible malware/file hashes)", "Medium", 10)
    if b64_blobs:
        add(f"{len(b64_blobs)} long Base64 blob(s) — possible encoded payload", "High", 15)

    lowered = text.lower()
    found_words = [w for w in _SUSPICIOUS_WORDS if w in lowered]
    if len(found_words) >= 3:
        add(f"Multiple social-engineering phrases: {', '.join(found_words[:5])}", "High", 18)
    elif found_words:
        add(f"Suspicious phrase(s): {', '.join(found_words[:5])}", "Low", 5)

    entropy = _shannon_entropy(text)
    if entropy > 4.5 and len(text) > 100:
        add(f"High text entropy ({entropy:.2f} bits/char) — may be encrypted/encoded content", "Medium", 8)

    risk = min(risk, 100)
    if risk >= 60:
        verdict = "High Risk — Likely Malicious Content"
    elif risk >= 35:
        verdict = "Medium Risk — Suspicious Content"
    elif risk >= 15:
        verdict = "Low Risk — Minor Concerns"
    else:
        verdict = "Minimal Risk — Appears Safe"

    return {
        "iocs": {
            "ip_addresses": ips,
            "urls": urls,
            "emails": emails,
            "hashes": hashes,
            "domains": domains,
            "base64_blobs": b64_blobs,
        },
        "indicators": indicators,
        "risk_score": risk,
        "verdict": verdict,
        "entropy": round(entropy, 2),
    }
