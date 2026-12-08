"""
Central secret, credential, token, JDBC URL, and card-number redaction.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
Ported from pulse-jdwp.
Ported from appserver-mcp.
"""

from __future__ import annotations

import re

# Private key PEM blocks
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

# AWS access keys and JWT tokens
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.(?:eyJ[A-Za-z0-9_-]{4,}\.)?[A-Za-z0-9_-]{4,}\b")

# WebLogic {AES}... and WebSphere {xor}... encrypted strings
_WLS_AES_RE = re.compile(r"\{AES\}[A-Za-z0-9+/=]{6,}")
_WAS_XOR_RE = re.compile(r"\{xor\}[A-Za-z0-9+/=]{4,}")

# Authorization headers and Bearer tokens
_AUTH_HDR_RE = re.compile(
    r"(?im)(\bAuthorization\s*:\s*(?:Bearer|Basic|Digest|Token)\s+)([^\s,;]+)"
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)")

# Generic scheme://user:pass@host (keeps scheme and @host; skips already-masked ***)
_URL_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^:/\s@]+):([^@\s]+)@")

# JDBC URLs: Oracle thin user/pass@host and query/semicolon/ampersand user=/password= params
_JDBC_SLASH_RE = re.compile(r"(jdbc:[a-zA-Z0-9:_-]+?:)([^/\s@:]+)/([^@\s]+)@")
_JDBC_PARAM_RE = re.compile(
    r"(?i)(jdbc:[^\s'\"<>]+?[?;&])(password|passwd|pwd|user|username)=([^;&\s'\"<>]+)"
)

# Secret-looking key names
_LONG_SECRET_RE = re.compile(
    r"(?:password|passwd|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|credential|authorization|cookie|session[_-]?id|jwt|bearer|"
    r"client[_-]?secret|signing[_-]?key|encryption[_-]?key)",
    re.IGNORECASE,
)
_SHORT_SECRET_PARTS = frozenset({"pwd", "pin", "pan", "ssn", "cvv", "cvc", "auth", "pass"})

# Key=value / key: value pairs and JSON key-value pairs
_KV_RE = re.compile(r"([A-Za-z0-9_.\-/]{2,64})(\s*[:=]\s*)(?:\"([^\"]*)\"|'([^']*)'|([^\s,;&\]\)}]+))")
_JSON_KV_RE = re.compile(r'"([A-Za-z0-9_.\-]{2,64})"(\s*:\s*)"([^"]*)"')

# Potential payment card numbers: 13-19 digits with optional spaces or hyphens
_LUHN_RUN_RE = re.compile(r"(?<![A-Za-z0-9])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])")


def _is_secret_key(key: str) -> bool:
    """Return True if a key name looks like a credential or secret, avoiding source filenames and exceptions."""
    if key.endswith((".java", ".kt", ".scala", ".groovy", "Exception", "Error", "Throwable")):
        return False
    if _LONG_SECRET_RE.search(key):
        return True
    camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    parts = [p.lower() for p in re.split(r"[^A-Za-z0-9]+", camel_split) if p]
    return any(p in _SHORT_SECRET_PARTS for p in parts)


def _passes_luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _mask_luhn(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = "".join(ch for ch in raw if ch.isdigit())
    if _passes_luhn(digits):
        return f"****{digits[-4:]}"
    return raw


def _mask_jdbc_params(text: str) -> str:
    """Mask user= and password= parameters inside JDBC URLs repeatedly while preserving host/port/db."""
    prev = None
    cur = text
    while prev != cur:
        prev = cur
        cur = _JDBC_PARAM_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=***", cur)
    return cur


def _mask_kv(match: re.Match[str]) -> str:
    key, sep = match.group(1), match.group(2)
    q_double, q_single, bare = match.group(3), match.group(4), match.group(5)
    if not _is_secret_key(key):
        return match.group(0)
    # Do not clobber exception header lines like "AuthException: ..." or already masked values
    raw_val = q_double if q_double is not None else (q_single if q_single is not None else (bare or ""))
    if raw_val in ("", "***", "<redacted>"):
        return match.group(0)
    if q_double is not None:
        return f'{key}{sep}"***"'
    if q_single is not None:
        return f"{key}{sep}'***'"
    return f"{key}{sep}***"


def _mask_json_kv(match: re.Match[str]) -> str:
    key, sep, val = match.group(1), match.group(2), match.group(3)
    if not _is_secret_key(key) or val in ("", "***", "<redacted>"):
        return match.group(0)
    return f'"{key}"{sep}"***"'


def redact_text(text: str) -> str:
    """Mask credentials, tokens, JDBC passwords, AWS keys, JWTs, PEM blocks, and Luhn card numbers."""
    if not text:
        return text
    out = _PEM_RE.sub("[REDACTED PEM PRIVATE KEY]", text)
    out = _AUTH_HDR_RE.sub(r"\1***", out)
    out = _BEARER_RE.sub(r"\1***", out)
    out = _AWS_KEY_RE.sub("AKIA***", out)
    out = _JWT_RE.sub("[REDACTED JWT]", out)
    out = _WLS_AES_RE.sub("{AES}***", out)
    out = _WAS_XOR_RE.sub("{xor}***", out)
    out = _URL_CREDS_RE.sub(r"\1***:***@", out)
    out = _JDBC_SLASH_RE.sub(r"\1***/***@", out)
    out = _mask_jdbc_params(out)
    out = _JSON_KV_RE.sub(_mask_json_kv, out)
    out = _KV_RE.sub(_mask_kv, out)
    out = _LUHN_RUN_RE.sub(_mask_luhn, out)
    return out
