"""Hop-by-hop stripping and forwarded-header spoofing guards."""
from __future__ import annotations

from typing import Dict, Iterable, Tuple

from .errors import HeaderCageError
from .validation import validate_header_name, validate_headers

HOP_BY_HOP_HEADERS = frozenset(
    (
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    )
)

FORWARDED_EXACT_HEADERS = frozenset(
    (
        "forwarded",
        "x-real-ip",
        "x-client-ip",
        "x-original-host",
        "x-original-url",
        "x-rewrite-url",
    )
)


def is_hop_by_hop_header(name: object) -> bool:
    """Return whether a header name is hop-by-hop or proxy-specific."""
    return isinstance(name, str) and name.lower() in HOP_BY_HOP_HEADERS


def is_forwarding_header(name: object) -> bool:
    """Return whether a header can carry client-controlled forwarding metadata."""
    if not isinstance(name, str):
        return False
    lowered = name.lower()
    return lowered in FORWARDED_EXACT_HEADERS or lowered.startswith("x-forwarded-")


def connection_nominated_headers(headers: object) -> Tuple[str, ...]:
    """Return lowercased header names nominated by every Connection header."""
    pairs = validate_headers(headers, allow_duplicates=False)
    nominated = []
    seen = set()
    for name, value in pairs:
        if name.lower() != "connection":
            continue
        chunks = value.split(",")
        if len(chunks) > 32:
            raise HeaderCageError("invalid_connection", "Connection contains too many tokens")
        for chunk in chunks:
            token = chunk.strip()
            if not token:
                raise HeaderCageError("invalid_connection", "Connection contains an empty token")
            validate_header_name(token)
            lowered = token.lower()
            if lowered not in seen:
                seen.add(lowered)
                nominated.append(lowered)
    return tuple(nominated)


def strip_untrusted_headers(
    headers: object,
    *,
    strip_forwarded: bool = True,
    strip_hop_by_hop: bool = True,
    extra_tokens: Iterable[str] = (),
) -> Dict[str, str]:
    """Return end-to-end headers safe to pass through a proxy boundary.

    Removes the fixed hop-by-hop set, every header nominated by Connection,
    and client-supplied forwarding metadata such as Forwarded, X-Forwarded-*,
    X-Real-IP, and X-Client-IP. Input pairs are strictly validated first, so
    CR/LF, NUL, control, obs-fold, bidirectional, non-ASCII, and duplicate-name
    smuggling cannot pass through unchanged.
    """
    if not isinstance(strip_forwarded, bool) or not isinstance(strip_hop_by_hop, bool):
        raise HeaderCageError("invalid_config", "strip flags must be booleans")
    pairs = validate_headers(headers, allow_duplicates=False)
    nominated = set(connection_nominated_headers(pairs))
    extras = []
    if isinstance(extra_tokens, (str, bytes)):
        raise HeaderCageError("invalid_config", "extra_tokens must be an iterable of header names")
    for token in extra_tokens:
        extras.append(validate_header_name(token).lower())
    nominated.update(extras)

    output: Dict[str, str] = {}
    for name, value in pairs:
        lowered = name.lower()
        if strip_hop_by_hop and (lowered in HOP_BY_HOP_HEADERS or lowered in nominated):
            continue
        if strip_forwarded and is_forwarding_header(lowered):
            continue
        output[name] = value
    return output


def find_forwarded_headers(headers: object) -> Tuple[str, ...]:
    """Return original names of forwarding headers present in input."""
    pairs = validate_headers(headers, allow_duplicates=False)
    return tuple(name for name, _value in pairs if is_forwarding_header(name))


def assert_no_forwarded_headers(headers: object) -> None:
    """Raise when client-controlled forwarding metadata is present."""
    found = find_forwarded_headers(headers)
    if found:
        raise HeaderCageError("forwarded_spoofing", "client-controlled forwarding headers are not trusted")
