"""Password strength analysis + secure generation (CyberShield legacy)."""

import hashlib
import math
import re
import secrets
import string

import requests

from ..config import NETWORK_TIMEOUT_SECONDS

COMMON_PASSWORDS = [
    "password", "123456", "123456789", "qwerty", "abc123",
    "monkey", "master", "dragon", "111111", "baseball",
    "iloveyou", "trustno1", "sunshine", "princess", "football",
    "shadow", "superman", "letmein", "welcome", "admin",
]
SEQUENTIAL_PATTERNS = [
    "abc", "bcd", "cde", "def", "efg", "123", "234",
    "345", "456", "567", "678", "789", "qwe", "wer",
    "ert", "rty", "asd", "sdf", "dfg", "zxc", "xcv",
]
SPECIAL_RE = r"[!@#$%^&*()\-_=+\[\]{}|;:'\",.<>?/`~\\]"


def _charset_size(password):
    charset = 0
    if re.search(r"[a-z]", password):
        charset += 26
    if re.search(r"[A-Z]", password):
        charset += 26
    if re.search(r"[0-9]", password):
        charset += 10
    if re.search(SPECIAL_RE, password):
        charset += 32
    return charset


def _crack_time(charset, length):
    gps = 1e10  # 10 billion guesses/sec (offline attack model)
    combos = charset ** length if charset else 0
    secs = combos / gps if gps else 0

    if secs < 1:
        return "Instantly"
    if secs < 60:
        return f"{secs:.0f} seconds"
    if secs < 3600:
        return f"{secs / 60:.0f} minutes"
    if secs < 86400:
        return f"{secs / 3600:.0f} hours"
    if secs < 2592000:
        return f"{secs / 86400:.0f} days"
    if secs < 31536000:
        return f"{secs / 2592000:.0f} months"
    if secs < 31536000 * 1000:
        return f"{secs / 31536000:.0f} years"
    if secs < 31536000 * 1e6:
        return f"{secs / 31536000:.2e} years"
    return "Centuries+"


def _hibp_check(password):
    """k-anonymity range check against HaveIBeenPwned (never sends the password)."""
    try:
        sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            timeout=NETWORK_TIMEOUT_SECONDS,
        )
        if resp.status_code == 200:
            for line in resp.text.splitlines():
                parts = line.split(":")
                if len(parts) != 2:
                    continue
                h, c = parts
                if h == suffix:
                    return True, int(c)
    except (requests.RequestException, ValueError):
        pass
    return False, 0


def analyze_password(password):
    charset = _charset_size(password)
    entropy = len(password) * math.log2(charset) if charset else 0

    checks = {
        "min_length_8": len(password) >= 8,
        "min_length_12": len(password) >= 12,
        "min_length_16": len(password) >= 16,
        "has_uppercase": bool(re.search(r"[A-Z]", password)),
        "has_lowercase": bool(re.search(r"[a-z]", password)),
        "has_digit": bool(re.search(r"[0-9]", password)),
        "has_special": bool(re.search(SPECIAL_RE, password)),
        "no_common": password.lower() not in COMMON_PASSWORDS,
        "no_repeating": not re.search(r"(.)\1{2,}", password),
        "no_sequential": not any(s in password.lower() for s in SEQUENTIAL_PATTERNS),
    }
    score = sum(checks.values())

    if score <= 3:
        strength, color = "Very Weak", "#e11d48"
    elif score <= 5:
        strength, color = "Weak", "#ea580c"
    elif score <= 7:
        strength, color = "Fair", "#d97706"
    elif score <= 9:
        strength, color = "Strong", "#65a30d"
    else:
        strength, color = "Very Strong", "#059669"

    breached, breach_count = _hibp_check(password)

    return {
        "length": len(password),
        "entropy": round(entropy, 2),
        "score": score,
        "max_score": len(checks),
        "strength": strength,
        "color": color,
        "checks": checks,
        "crack_time": _crack_time(charset, len(password)),
        "breached": breached,
        "breach_count": breach_count,
    }


def generate_password(length=16, use_upper=True, use_lower=True,
                      use_digits=True, use_special=True, exclude_ambiguous=False):
    pool = ""
    required = []

    if use_lower:
        chars = string.ascii_lowercase
        if exclude_ambiguous:
            chars = chars.replace("l", "").replace("o", "")
        pool += chars
        required.append(secrets.choice(chars))
    if use_upper:
        chars = string.ascii_uppercase
        if exclude_ambiguous:
            chars = chars.replace("I", "").replace("O", "")
        pool += chars
        required.append(secrets.choice(chars))
    if use_digits:
        chars = string.digits
        if exclude_ambiguous:
            chars = chars.replace("0", "").replace("1", "")
        pool += chars
        required.append(secrets.choice(chars))
    if use_special:
        chars = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        pool += chars
        required.append(secrets.choice(chars))

    if not pool:
        pool = string.ascii_letters + string.digits

    length = max(length, len(required))
    pwd_list = required + [secrets.choice(pool) for _ in range(length - len(required))]

    # Fisher-Yates shuffle driven by the CSPRNG
    for i in range(len(pwd_list) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        pwd_list[i], pwd_list[j] = pwd_list[j], pwd_list[i]

    password = "".join(pwd_list)
    return {"password": password, "length": len(password)}
