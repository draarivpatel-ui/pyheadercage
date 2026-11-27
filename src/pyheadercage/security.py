"""Security response header builder and auditor."""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

from .errors import AuditFinding, AuditReport, HeaderCageError
from .validation import validate_header, validate_headers

HSTS = "Strict-Transport-Security"
CSP = "Content-Security-Policy"
NOSNIFF = "X-Content-Type-Options"
REFERRER = "Referrer-Policy"
PERMISSIONS = "Permissions-Policy"
COOP = "Cross-Origin-Opener-Policy"
COEP = "Cross-Origin-Embedder-Policy"
CORP = "Cross-Origin-Resource-Policy"
XFO = "X-Frame-Options"
CACHE_CONTROL = "Cache-Control"
PRAGMA = "Pragma"
OAC = "Origin-Agent-Cluster"
DNS_PREFETCH = "X-DNS-Prefetch-Control"

KNOWN_HEADERS = frozenset(
    (
        HSTS,
        CSP,
        NOSNIFF,
        REFERRER,
        PERMISSIONS,
        COOP,
        COEP,
        CORP,
        XFO,
        CACHE_CONTROL,
        PRAGMA,
        OAC,
        DNS_PREFETCH,
    )
)

_STRICT_CSP = (
    "default-src 'self'; base-uri 'self'; object-src 'none'; "
    "frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests"
)
_API_CSP = "default-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
_RELAXED_CSP = "default-src 'self' https: data:; base-uri 'self'; object-src 'none'; frame-ancestors 'self'"

PRESETS: Dict[str, Dict[str, str]] = {
    "strict": {
        HSTS: "max-age=31536000; includeSubDomains",
        CSP: _STRICT_CSP,
        NOSNIFF: "nosniff",
        REFERRER: "no-referrer",
        PERMISSIONS: (
            "accelerometer=(), autoplay=(), camera=(), geolocation=(), gyroscope=(), "
            "magnetometer=(), microphone=(), payment=(), usb=()"
        ),
        COOP: "same-origin",
        COEP: "require-corp",
        CORP: "same-origin",
        XFO: "DENY",
        OAC: "?1",
        DNS_PREFETCH: "off",
    },
    "api": {
        HSTS: "max-age=31536000; includeSubDomains",
        CSP: _API_CSP,
        NOSNIFF: "nosniff",
        REFERRER: "no-referrer",
        PERMISSIONS: "camera=(), geolocation=(), microphone=(), payment=()",
        COOP: "same-origin",
        COEP: "require-corp",
        CORP: "same-origin",
        XFO: "DENY",
        OAC: "?1",
        DNS_PREFETCH: "off",
    },
    "relaxed": {
        HSTS: "max-age=86400",
        CSP: _RELAXED_CSP,
        NOSNIFF: "nosniff",
        REFERRER: "strict-origin-when-cross-origin",
        PERMISSIONS: "camera=(), microphone=(), payment=()",
        COOP: "same-origin-allow-popups",
        COEP: "credentialless",
        CORP: "same-site",
        XFO: "SAMEORIGIN",
        OAC: "?1",
        DNS_PREFETCH: "off",
    },
}

_REFERRER_VALUES = frozenset(
    (
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    )
)
_COOP_VALUES = frozenset(("unsafe-none", "same-origin-allow-popups", "same-origin"))
_COEP_VALUES = frozenset(("unsafe-none", "require-corp", "credentialless"))
_CORP_VALUES = frozenset(("same-site", "same-origin", "cross-origin"))


class SecurityHeaderConfigError(HeaderCageError):
    """Raised for invalid security header builder configuration."""

    def __init__(self, message: str) -> None:
        super().__init__("invalid_config", message)


def build_security_headers(
    preset: str = "strict",
    *,
    overrides: Optional[Mapping[str, str]] = None,
    disable: Optional[Iterable[str]] = None,
    sensitive: bool = False,
) -> Dict[str, str]:
    """Return a fresh mapping of hardened HTTP response headers.

    ``preset`` is one of ``strict``, ``api``, or ``relaxed``. Overrides and
    disables are limited to known security headers so misspellings cannot
    silently drop protection. ``sensitive=True`` adds no-store cache policy
    suitable for responses containing credentials, tokens, or personal data.
    """
    if preset not in PRESETS:
        raise SecurityHeaderConfigError("unknown security header preset")
    headers = dict(PRESETS[preset])
    if sensitive:
        headers[CACHE_CONTROL] = "no-store, max-age=0"
        headers[PRAGMA] = "no-cache"

    if disable is not None:
        if isinstance(disable, (str, bytes)):
            raise SecurityHeaderConfigError("disable must be an iterable of header names")
        for name in disable:
            if name not in KNOWN_HEADERS:
                raise SecurityHeaderConfigError("unknown security header in disable list")
            headers.pop(name, None)

    if overrides is not None:
        if not isinstance(overrides, Mapping):
            raise SecurityHeaderConfigError("overrides must be a mapping")
        for name, value in overrides.items():
            if name not in KNOWN_HEADERS:
                raise SecurityHeaderConfigError("unknown security header in overrides")
            try:
                validate_header(name, value)
            except HeaderCageError as exc:
                raise SecurityHeaderConfigError(exc.message) from exc
            headers[name] = value

    for name, value in tuple(headers.items()):
        try:
            validate_header(name, value)
        except HeaderCageError as exc:
            raise SecurityHeaderConfigError(exc.message) from exc
    return headers


def _finding(findings: List[AuditFinding], header: str, severity: str, code: str, message: str) -> None:
    findings.append(AuditFinding(header=header, severity=severity, code=code, message=message))


def _normalized_headers(headers: object, findings: List[AuditFinding]) -> Dict[str, str]:
    try:
        pairs = validate_headers(headers, allow_duplicates=False)
    except HeaderCageError as exc:
        _finding(findings, "", "error", exc.code, exc.message)
        return {}
    return {name.lower(): value for name, value in pairs}


def _parse_csp(value: str) -> Tuple[Dict[str, List[str]], Tuple[str, ...]]:
    directives = {}
    duplicates = []
    for chunk in value.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split()
        name = parts[0].lower()
        if name in directives:
            duplicates.append(name)
            continue
        directives[name] = parts[1:]
    return directives, tuple(duplicates)


def _audit_csp(value: Optional[str], findings: List[AuditFinding]) -> None:
    if value is None:
        _finding(findings, CSP, "error", "missing", "Content-Security-Policy is missing")
        return
    directives, duplicates = _parse_csp(value)
    if not directives:
        _finding(findings, CSP, "error", "empty", "Content-Security-Policy is empty")
        return
    if duplicates:
        _finding(findings, CSP, "error", "duplicate_directive", "CSP contains a duplicate directive")
    default_sources = directives.get("default-src", [])
    if not default_sources:
        _finding(findings, CSP, "error", "missing_default_src", "CSP lacks default-src")
    if "*" in default_sources or "*" in directives.get("script-src", []):
        _finding(findings, CSP, "error", "wildcard_source", "CSP uses a wildcard source")
    unsafe_locations = []
    for directive in ("default-src", "script-src", "style-src"):
        if "'unsafe-inline'" in directives.get(directive, []):
            unsafe_locations.append(directive)
    if unsafe_locations:
        _finding(findings, CSP, "warning", "unsafe_inline", "CSP allows inline execution or style")
    if "'unsafe-eval'" in directives.get("default-src", []) or "'unsafe-eval'" in directives.get("script-src", []):
        _finding(findings, CSP, "error", "unsafe_eval", "CSP allows unsafe-eval")
    if "'none'" not in directives.get("object-src", []):
        _finding(findings, CSP, "error", "object_src_not_none", "CSP object-src should be 'none'")
    if "base-uri" not in directives:
        _finding(findings, CSP, "error", "missing_base_uri", "CSP lacks base-uri")
    frame_ancestors = directives.get("frame-ancestors")
    if not frame_ancestors:
        _finding(findings, CSP, "error", "missing_frame_ancestors", "CSP lacks frame-ancestors")
    elif "*" in frame_ancestors:
        _finding(findings, CSP, "error", "frame_ancestors_wildcard", "CSP frame-ancestors permits every origin")


def _audit_hsts(value: Optional[str], findings: List[AuditFinding]) -> None:
    if value is None:
        _finding(findings, HSTS, "error", "missing", "Strict-Transport-Security is missing")
        return
    match = re.search(r"(?:^|;)\s*max-age\s*=\s*([0-9]+)\s*(?:;|$)", value, re.IGNORECASE)
    if not match:
        _finding(findings, HSTS, "error", "missing_max_age", "HSTS lacks a numeric max-age")
        return
    max_age = int(match.group(1))
    if max_age < 31536000:
        _finding(findings, HSTS, "error", "short_max_age", "HSTS max-age is below one year")
    if "includesubdomains" not in value.lower():
        _finding(findings, HSTS, "warning", "missing_include_subdomains", "HSTS does not include subdomains")


def audit_security_headers(headers: object, *, sensitive: bool = False) -> AuditReport:
    """Audit a response header mapping against strict security invariants."""
    findings: List[AuditFinding] = []
    normalized = _normalized_headers(headers, findings)

    _audit_csp(normalized.get(CSP.lower()), findings)
    _audit_hsts(normalized.get(HSTS.lower()), findings)

    nosniff = normalized.get(NOSNIFF.lower())
    if nosniff is None:
        _finding(findings, NOSNIFF, "error", "missing", "X-Content-Type-Options is missing")
    elif nosniff.lower() != "nosniff":
        _finding(findings, NOSNIFF, "error", "invalid_value", "X-Content-Type-Options must be nosniff")

    referrer = normalized.get(REFERRER.lower())
    if referrer is None:
        _finding(findings, REFERRER, "error", "missing", "Referrer-Policy is missing")
    else:
        values = [item.strip() for item in referrer.split(",") if item.strip()]
        if not values or any(item not in _REFERRER_VALUES for item in values):
            _finding(findings, REFERRER, "error", "invalid_value", "Referrer-Policy contains an unknown value")
        elif "unsafe-url" in values:
            _finding(findings, REFERRER, "warning", "unsafe_url", "Referrer-Policy allows unsafe-url")

    permissions = normalized.get(PERMISSIONS.lower())
    if permissions is None:
        _finding(findings, PERMISSIONS, "error", "missing", "Permissions-Policy is missing")
    elif not permissions.strip():
        _finding(findings, PERMISSIONS, "error", "empty", "Permissions-Policy is empty")

    coop = normalized.get(COOP.lower())
    if coop is None:
        _finding(findings, COOP, "error", "missing", "Cross-Origin-Opener-Policy is missing")
    elif coop not in _COOP_VALUES:
        _finding(findings, COOP, "error", "invalid_value", "Cross-Origin-Opener-Policy is unknown")
    elif coop != "same-origin":
        _finding(findings, COOP, "warning", "weakened", "Cross-Origin-Opener-Policy is not same-origin")

    coep = normalized.get(COEP.lower())
    if coep is None:
        _finding(findings, COEP, "error", "missing", "Cross-Origin-Embedder-Policy is missing")
    elif coep not in _COEP_VALUES:
        _finding(findings, COEP, "error", "invalid_value", "Cross-Origin-Embedder-Policy is unknown")
    elif coep == "unsafe-none":
        _finding(findings, COEP, "warning", "weakened", "Cross-Origin-Embedder-Policy is unsafe-none")

    corp = normalized.get(CORP.lower())
    if corp is None:
        _finding(findings, CORP, "error", "missing", "Cross-Origin-Resource-Policy is missing")
    elif corp not in _CORP_VALUES:
        _finding(findings, CORP, "error", "invalid_value", "Cross-Origin-Resource-Policy is unknown")
    elif corp == "cross-origin":
        _finding(findings, CORP, "warning", "weakened", "Cross-Origin-Resource-Policy allows cross-origin embedding")

    xfo = normalized.get(XFO.lower())
    if xfo is not None and xfo.upper() not in ("DENY", "SAMEORIGIN"):
        _finding(findings, XFO, "error", "invalid_value", "X-Frame-Options must be DENY or SAMEORIGIN")

    if sensitive:
        cache = normalized.get(CACHE_CONTROL.lower())
        if cache is None:
            _finding(findings, CACHE_CONTROL, "error", "missing", "sensitive responses require Cache-Control")
        else:
            tokens = {item.strip().lower() for item in cache.split(",")}
            if "no-store" not in tokens:
                _finding(findings, CACHE_CONTROL, "error", "missing_no_store", "sensitive responses require no-store")

    for leak_header in ("server", "x-powered-by"):
        if leak_header in normalized:
            _finding(findings, leak_header, "warning", "technology_disclosure", "response discloses technology details")

    ok = not any(finding.severity == "error" for finding in findings)
    return AuditReport(ok=ok, findings=tuple(findings))
