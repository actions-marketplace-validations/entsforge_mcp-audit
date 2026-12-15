"""Unified secret detection & redaction helpers used across all output paths."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# High-confidence provider token prefixes and patterns
SECRET_VALUE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("GitLab PAT", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("HuggingFace token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Credentialed URL", re.compile(r"\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@")),
]

KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"^(sk-proj-|sk-ant-|sk-live-|sk-test-|sk_live_|sk_test_|rk_live_|rk_test_|"
    r"github_pat_|ghp_|gho_|ghu_|ghs_|ghr_|glpat-|xox[baprs]-|AIza|AKIA|ASIA|hf_|sk-)"
)

SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[_-])(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|AUTH|AUTHORIZATION|PRIVATE[_-]?KEY|"
    r"ACCESS[_-]?KEY|CLIENT[_-]?SECRET|PAT|BEARER|COOKIE|CREDENTIAL)(?:$|[_-])",
    re.IGNORECASE,
)

# In URL query params, bare `?key=...` is also commonly an API credential
SENSITIVE_QUERY_KEY_RE = re.compile(
    r"^(?:key|api[_-]?key|access[_-]?key|token|secret|password|passwd|auth)$",
    re.IGNORECASE,
)

_HEADER_KV_RE = re.compile(r"^([A-Za-z0-9_-]+)(\s*:\s*)(.+)$")
_BEARER_RE = re.compile(r"(Bearer\s+)([^\s\"']+)", re.IGNORECASE)
_URL_IN_TEXT_RE = re.compile(r"(?:git\+)?[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'`,;)>]+")


def is_sensitive_flag(flag: str) -> bool:
    """Return True if a long CLI flag name (e.g. `--db-password`, `--github-token`) carries secrets.

    Intentionally excludes short single-dash flags like `-p` (which commonly mean port/publish/package).
    """
    if not flag.startswith("--") or "=" in flag:
        return False
    name = flag.lstrip("-")
    return bool(SENSITIVE_KEY_RE.search(name))


def redact_secret(value: str) -> str:
    """Safely mask a secret value without leaking suffix entropy.

    - Known structured tokens keep only their public type prefix (e.g. `ghp_***`).
    - Passwords and generic secrets are completely masked as `****`.
    """
    s = value.strip()
    if not s:
        return "****"
    if s.lower().startswith("bearer "):
        inner = s[7:].strip()
        return f"Bearer {redact_secret(inner)}"
    m = KNOWN_TOKEN_PREFIX_RE.match(s)
    if m:
        return f"{m.group(1)}***"
    return "****"


def redact_url(url: str) -> str:
    """Mask userinfo credentials (both `user:pass@` and `token@`) and sensitive query parameters."""
    prefix = ""
    working = url
    if working.lower().startswith("git+"):
        prefix = working[:4]
        working = working[4:]

    try:
        parsed = urlsplit(working)
    except Exception:
        return url

    if not parsed.scheme or not parsed.netloc:
        return url

    # Mask userinfo: `user:pass@host` -> `user:****@host`, `token@host` -> `<redacted>@host`
    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user, pwd = userinfo.split(":", 1)
            netloc = f"{user}:{redact_secret(pwd)}@{hostport}"
        elif userinfo.lower() != "git":
            netloc = f"{redact_secret(userinfo)}@{hostport}"

    # Mask sensitive query params or values matching secret patterns
    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs: list[tuple[str, str]] = []
        changed = False
        for k, v in pairs:
            if (
                SENSITIVE_KEY_RE.search(k)
                or SENSITIVE_QUERY_KEY_RE.fullmatch(k)
                or any(p.search(v) for _, p in SECRET_VALUE_PATTERNS)
            ):
                redacted_pairs.append((k, redact_secret(v)))
                changed = True
            else:
                redacted_pairs.append((k, v))
        if changed:
            query = urlencode(redacted_pairs, safe="*")

    return prefix + urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))


def redact_text(text: str) -> str:
    """Scrub URLs (userinfo + sensitive query params), Bearer tokens, and known API keys from free text."""
    # First redact any embedded URLs (handles `git+https://ghp_...@github.com/o/r`, `?key=...`, etc.)
    out = _URL_IN_TEXT_RE.sub(lambda m: redact_url(m.group(0)), text)

    # Redact Bearer tokens
    out = _BEARER_RE.sub(
        lambda m: m.group(0)
        if m.group(2).startswith(("$", "%"))
        else f"{m.group(1)}{redact_secret(m.group(2))}",
        out,
    )

    # Redact known secret token patterns
    for label, pattern in SECRET_VALUE_PATTERNS:
        if label == "Credentialed URL":
            continue
        out = pattern.sub(lambda m: redact_secret(m.group(0)), out)
    return out


def redact_value(obj: Any) -> Any:
    """Recursively redact secrets inside structured finding `detail` payloads."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {k: redact_value(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_value(v) for v in obj]
    return obj


def _is_env_placeholder_like(val: str) -> bool:
    s = val.strip()
    return bool(
        re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%", s)
    )


def redact_args(args: list[str]) -> list[str]:
    """Mask secrets in CLI argument arrays (--db-password secret, --flag=secret, headers, URLs, tokens)."""
    result: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]

        # Space-separated sensitive long flag: `--db-password SuperSecret`, `--github-token ghp_...`
        if is_sensitive_flag(arg) and i + 1 < len(args):
            result.append(arg)
            nxt = args[i + 1]
            result.append(nxt if _is_env_placeholder_like(nxt) else redact_secret(nxt))
            i += 2
            continue

        # Key=Value flag: `--api-key=secret` or `--db-password=secret`
        if "=" in arg:
            flag_part, val_part = arg.split("=", 1)
            key_clean = flag_part.lstrip("-")
            if SENSITIVE_KEY_RE.search(key_clean) and not _is_env_placeholder_like(val_part):
                result.append(f"{flag_part}={redact_secret(val_part)}")
            elif "://" in val_part:
                result.append(f"{flag_part}={redact_url(val_part)}")
            else:
                result.append(f"{flag_part}={redact_text(val_part)}")
            i += 1
            continue

        # Header-style argument: `"X-Api-Key: secret"` or `"Authorization: Bearer ..."`
        hdr_m = _HEADER_KV_RE.match(arg)
        if hdr_m and "://" not in arg:
            hname, sep, hval = hdr_m.group(1), hdr_m.group(2), hdr_m.group(3)
            if SENSITIVE_KEY_RE.search(hname) and not _is_env_placeholder_like(hval):
                result.append(f"{hname}{sep}{redact_secret(hval)}")
                i += 1
                continue

        # Standalone URL or token argument
        if "://" in arg:
            result.append(redact_url(arg))
        else:
            result.append(redact_text(arg))
        i += 1

    return result
