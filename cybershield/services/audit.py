"""Unified Security Audit — the NexGuard command-centre orchestrator.

Runs every applicable check against one target and fuses the results
into a single weighted posture score with prioritised recommendations.
"""

import datetime
import threading
import urllib.parse

from . import network, websec

# Weights sum to 100
WEIGHTS = {
    "headers": 25,
    "ssl": 20,
    "vulnerabilities": 20,
    "dns": 15,
    "phishing": 10,
    "domain": 10,
}

_recent_lock = threading.Lock()
_recent_audits = []  # ring buffer, newest first
MAX_RECENT = 20


def _grade_for(score):
    if score >= 90:
        return "A+"
    if score >= 80:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _section_score(section, data):
    """Normalise each section's native metric to 0-100."""
    if data is None:
        return None
    if section == "headers":
        return data.get("score", 0)
    if section == "ssl":
        return data.get("score", 0)
    if section == "vulnerabilities":
        return data.get("score", 0)
    if section == "dns":
        score = 100
        if not data.get("dnssec_validated"):
            score -= 25
        if not data.get("has_spf"):
            score -= 20
        if not data.get("has_dmarc"):
            score -= 20
        if not data.get("records", {}).get("A") and not data.get("records", {}).get("AAAA"):
            score -= 35
        return max(score, 0)
    if section == "phishing":
        return 100 - data.get("risk_score", 0)
    if section == "domain":
        score = 100
        score -= 25 * len(data.get("risk_flags", []))
        return max(score, 0)
    return None


def _recommendations(sections):
    recs = []

    headers = sections.get("headers")
    if headers:
        missing = [r["header"] for r in headers["results"] if not r["present"]]
        for h in missing[:4]:
            recs.append(f"Add the {h} response header")

    ssl_data = sections.get("ssl")
    if ssl_data:
        for c in ssl_data["checks"]:
            if c["status"] == "fail":
                recs.append(f"SSL/TLS: {c['name']} — {c['detail']}")
            elif c["status"] == "warn":
                recs.append(f"SSL/TLS: {c['name']} — {c['detail']}")

    vuln = sections.get("vulnerabilities")
    if vuln:
        for c in vuln["checks"]:
            if c["status"] == "fail":
                recs.append(f"Vulnerability: {c['name']} — {c['detail']}")

    dns = sections.get("dns")
    if dns:
        if not dns.get("dnssec_validated"):
            recs.append("Enable DNSSEC signing for the domain")
        if not dns.get("has_spf"):
            recs.append("Publish an SPF record to reduce email spoofing")
        if not dns.get("has_dmarc"):
            recs.append("Publish a DMARC record (_dmarc TXT)")

    phishing = sections.get("phishing")
    if phishing and phishing.get("risk_score", 0) >= 40:
        recs.append("URL shows phishing-like traits — review before trusting links to this target")

    domain = sections.get("domain")
    if domain:
        for flag in domain.get("risk_flags", []):
            recs.append(f"Domain intelligence: {flag}")

    return recs[:12]


def run_audit(raw_url):
    from ..utils import normalize_url
    import urllib.parse

    url, error = normalize_url(raw_url)
    if error:
        raise ValueError(error)
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if not host:
        raise ValueError("URL must include a valid host")

    sections = {}
    errors = {}

    def run(name, fn, *args):
        try:
            sections[name] = fn(*args)
        except ValueError as exc:
            errors[name] = str(exc)
        except Exception as exc:  # never let one section sink the whole audit
            errors[name] = f"Check failed: {exc}"

    run("headers", websec.check_security_headers, url)
    run("ssl", network.analyze_ssl, host)
    run("vulnerabilities", websec.scan_vulnerabilities, url)
    run("dns", network.dns_lookup, host)
    run("phishing", websec.check_phishing, url)
    run("domain", websec.domain_intel, host)

    weighted_total = 0.0
    weight_used = 0
    section_scores = {}
    for name, weight in WEIGHTS.items():
        score = _section_score(name, sections.get(name))
        section_scores[name] = score
        if score is not None:
            weighted_total += score * weight
            weight_used += weight

    composite = round(weighted_total / weight_used) if weight_used else 0

    result = {
        "target": url,
        "host": host,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "sections": sections,
        "section_scores": section_scores,
        "errors": errors,
        "composite_score": composite,
        "grade": _grade_for(composite),
        "recommendations": _recommendations(sections),
    }

    with _recent_lock:
        _recent_audits.insert(0, {
            "target": url,
            "timestamp": result["timestamp"],
            "composite_score": composite,
            "grade": result["grade"],
            "sections_completed": len(sections),
        })
        del _recent_audits[MAX_RECENT:]

    return result


def recent_audits():
    with _recent_lock:
        return list(_recent_audits)
