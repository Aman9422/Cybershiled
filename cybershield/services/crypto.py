"""Hash generation + encoder/decoder (CyberShield legacy)."""

import base64
import binascii
import hashlib
import urllib.parse

MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".",
    "F": "..-.", "G": "--.", "H": "....", "I": "..", "J": ".---",
    "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---",
    "P": ".--.", "Q": "--.-", "R": ".-.", "S": "...", "T": "-",
    "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--",
    "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
    "3": "...--", "4": "....-", "5": ".....", "6": "-....",
    "7": "--...", "8": "---..", "9": "----.", " ": "/",
}
MORSE_REV = {v: k for k, v in MORSE.items()}

SUPPORTED_METHODS = {"base64", "base32", "hex", "binary", "url", "caesar", "rot13", "xor", "morse"}


def generate_hashes(text):
    return {
        "MD5": hashlib.md5(text.encode()).hexdigest(),
        "SHA-1": hashlib.sha1(text.encode()).hexdigest(),
        "SHA-256": hashlib.sha256(text.encode()).hexdigest(),
        "SHA-512": hashlib.sha512(text.encode()).hexdigest(),
        "SHA3-256": hashlib.sha3_256(text.encode()).hexdigest(),
        "SHA3-512": hashlib.sha3_512(text.encode()).hexdigest(),
        "BLAKE2b": hashlib.blake2b(text.encode()).hexdigest(),
        "BLAKE2s": hashlib.blake2s(text.encode()).hexdigest(),
    }


def _caesar(text, shift):
    out = ""
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            out += chr((ord(ch) - base + shift) % 26 + base)
        else:
            out += ch
    return out


def encode_decode(text, operation, method, key="3"):
    if operation not in {"encode", "decode"}:
        raise ValueError("operation must be 'encode' or 'decode'")
    if method not in SUPPORTED_METHODS:
        raise ValueError("Unsupported method")

    try:
        if method == "base64":
            result = (
                base64.b64encode(text.encode()).decode()
                if operation == "encode"
                else base64.b64decode(text.encode()).decode()
            )
        elif method == "base32":
            result = (
                base64.b32encode(text.encode()).decode()
                if operation == "encode"
                else base64.b32decode(text.encode()).decode()
            )
        elif method == "hex":
            result = (
                text.encode().hex()
                if operation == "encode"
                else bytes.fromhex(text).decode()
            )
        elif method == "binary":
            if operation == "encode":
                result = " ".join(format(ord(c), "08b") for c in text)
            else:
                bits = text.replace(" ", "")
                if not bits or len(bits) % 8 != 0 or not set(bits).issubset({"0", "1"}):
                    raise ValueError("Invalid binary input")
                result = "".join(
                    chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits), 8)
                )
        elif method == "url":
            result = (
                urllib.parse.quote(text, safe="")
                if operation == "encode"
                else urllib.parse.unquote(text)
            )
        elif method == "caesar":
            if not isinstance(key, str):
                key = str(key)
            shift = int(key) if key.lstrip("-").isdigit() else 3
            if operation == "decode":
                shift = -shift
            result = _caesar(text, shift)
        elif method == "rot13":
            result = _caesar(text, 13)
        elif method == "xor":
            if not isinstance(key, str):
                key = str(key)
            k = key if key else "K"
            if operation == "encode":
                xored = "".join(
                    chr(ord(c) ^ ord(k[i % len(k)])) for i, c in enumerate(text)
                )
                result = base64.b64encode(xored.encode("latin-1")).decode()
            else:
                decoded = base64.b64decode(text).decode("latin-1")
                result = "".join(
                    chr(ord(c) ^ ord(k[i % len(k)])) for i, c in enumerate(decoded)
                )
        elif method == "morse":
            if operation == "encode":
                result = " ".join(MORSE.get(c.upper(), c) for c in text)
            else:
                result = "".join(MORSE_REV.get(c, c) for c in text.split(" "))
    except (UnicodeDecodeError, ValueError, binascii.Error):
        raise ValueError("Input cannot be decoded using the selected method")

    return {"result": result, "method": method, "operation": operation}
