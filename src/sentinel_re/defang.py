"""Shared defanging and allowlist utilities for CTI artifacts."""

from __future__ import annotations

import re

ALLOWLISTED_DOMAINS = frozenset(
    {
        "bazaar.abuse.ch",
        "attack.mitre.org",
        "github.com",
        "docs.oasis-open.org",
    }
)

_URL_RE = re.compile(r"\b(https?)://([^\s/\"')>\]]+)([^\s\"')>\]]*)", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b")
_DOMAIN_RE = re.compile(r"\b([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)\b")


def is_allowlisted_host(host: str) -> bool:
    host_l = host.split(":")[0].lower().rstrip(".")
    return any(host_l == d or host_l.endswith("." + d) for d in ALLOWLISTED_DOMAINS)


def defang_url(url: str) -> str:
    """Defang an HTTP/HTTPS URL unless its host is allowlisted."""
    def _repl(match: re.Match[str]) -> str:
        scheme, host, rest = match.group(1), match.group(2), match.group(3)
        if is_allowlisted_host(host):
            return match.group(0)
        defanged_scheme = "hxxps" if scheme.lower() == "https" else "hxxp"
        defanged_host = host.replace(".", "[.]")
        return f"{defanged_scheme}://{defanged_host}{rest}"

    return _URL_RE.sub(_repl, url)


def defang_ipv4(ip: str) -> str:
    return ip.replace(".", "[.]")


def defang_domain(domain: str) -> str:
    if is_allowlisted_host(domain):
        return domain
    return domain.replace(".", "[.]")


def defang_text(text: str) -> str:
    """Defang all non-allowlisted URLs and IPv4 addresses in arbitrary prose."""
    out = defang_url(text)
    out = _IPV4_RE.sub(lambda m: defang_ipv4(m.group(1)), out)
    return out


def find_defang_violations(text: str) -> list[str]:
    """Return any live http(s):// (non-allowlisted) or undefanged IPv4 occurrences."""
    violations: list[str] = []
    for m in _URL_RE.finditer(text):
        if not is_allowlisted_host(m.group(2)):
            violations.append(f"live_url:{m.group(0)}")
    for m in _IPV4_RE.finditer(text):
        ip = m.group(1)
        # Skip version-like strings preceded by 'v' or inside standard metadata? _IPV4_RE already uses \b
        violations.append(f"live_ipv4:{ip}")
    return violations
