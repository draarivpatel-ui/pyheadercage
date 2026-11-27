"""Strict RFC 9110 header name and value validation."""
from __future__ import annotations

from typing import Iterable, Mapping, Tuple

from .errors import HeaderCageError

MAX_HEADER_NAME_LENGTH = 128
MAX_HEADER_VALUE_LENGTH = 8192

TOKEN_CHARS = frozenset("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
BIDI_CODEPOINTS = frozenset(
    (
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    )
)
ZERO_WIDTH_CODEPOINTS = frozenset((0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF))


def validate_header_name(name: object) -> str:
    """Return a valid RFC 9110 token header name or raise."""
    if not isinstance(name, str):
        raise HeaderCageError("invalid_name", "header name must be a string")
    if not name:
        raise HeaderCageError("invalid_name", "header name must not be empty")
    if len(name) > MAX_HEADER_NAME_LENGTH:
        raise HeaderCageError("invalid_name", "header name exceeds the length limit")
    for char in name:
        if char not in TOKEN_CHARS:
            raise HeaderCageError("invalid_name", "header name contains a character outside the RFC 9110 token set")
    return name


def is_valid_header_name(name: object) -> bool:
    """Return whether ``name`` is a valid header name."""
    try:
        validate_header_name(name)
    except HeaderCageError:
        return False
    return True


def _value_error_code(char: str) -> str:
    codepoint = ord(char)
    if char == "\r" or char == "\n":
        return "crlf"
    if codepoint == 0:
        return "nul"
    if codepoint < 0x20 or codepoint == 0x7F:
        return "control_character"
    if codepoint in BIDI_CODEPOINTS:
        return "bidi"
    if codepoint in ZERO_WIDTH_CODEPOINTS:
        return "unicode_smuggling"
    if codepoint > 0x7E:
        return "non_ascii"
    return "control_character"


def validate_header_value(value: object, *, max_length: int = MAX_HEADER_VALUE_LENGTH) -> str:
    """Return a safe ASCII header value or raise.

    Horizontal tab and printable ASCII are accepted. CR, LF, NUL, all other
    C0 controls, DEL, obsolete folding material, bidirectional controls, and
    every non-ASCII character are rejected. RFC 9110 permits obs-text in some
    contexts, but this library intentionally rejects it because high-byte and
    Unicode handling differs across intermediaries.
    """
    if not isinstance(value, str):
        raise HeaderCageError("invalid_value", "header value must be a string")
    if not isinstance(max_length, int) or isinstance(max_length, bool) or max_length < 1:
        raise HeaderCageError("invalid_config", "max_length must be a positive integer")
    if len(value) > max_length:
        raise HeaderCageError("value_too_long", "header value exceeds the length limit")
    for char in value:
        codepoint = ord(char)
        if char == "\t" or 0x20 <= codepoint <= 0x7E:
            continue
        raise HeaderCageError(_value_error_code(char), "header value contains an unsafe character")
    return value


def is_valid_header_value(value: object) -> bool:
    """Return whether ``value`` is a safe header value."""
    try:
        validate_header_value(value)
    except HeaderCageError:
        return False
    return True


def validate_header(name: object, value: object) -> Tuple[str, str]:
    """Validate one name/value pair and return it unchanged."""
    return validate_header_name(name), validate_header_value(value)


def _iter_header_pairs(headers: object):
    if isinstance(headers, Mapping):
        return list(headers.items())
    if isinstance(headers, (str, bytes, bytearray)):
        raise HeaderCageError("invalid_headers", "headers must be a mapping or iterable of pairs")
    try:
        pairs = list(headers)  # type: ignore[arg-type]
    except TypeError:
        raise HeaderCageError("invalid_headers", "headers must be a mapping or iterable of pairs")
    return pairs


def validate_headers(headers: object, *, allow_duplicates: bool = False) -> Tuple[Tuple[str, str], ...]:
    """Validate a mapping or iterable of header pairs.

    Case-insensitive duplicates are rejected by default because duplicate
    semantics differ by header and are a recurring request-smuggling source.
    Pass ``allow_duplicates=True`` only when the caller applies a correct
    header-specific combination rule afterwards.
    """
    pairs = _iter_header_pairs(headers)
    output = []
    seen = set()
    for pair in pairs:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise HeaderCageError("invalid_headers", "each header entry must be a name/value pair")
        name, value = validate_header(pair[0], pair[1])
        lowered = name.lower()
        if not allow_duplicates and lowered in seen:
            raise HeaderCageError("duplicate_header", "duplicate header names are not allowed")
        seen.add(lowered)
        output.append((name, value))
    return tuple(output)


def has_forbidden_unicode(value: object) -> bool:
    """Return whether a value contains bidirectional, zero-width, or non-ASCII characters."""
    if not isinstance(value, str):
        return True
    for char in value:
        codepoint = ord(char)
        if codepoint > 0x7E or codepoint in BIDI_CODEPOINTS or codepoint in ZERO_WIDTH_CODEPOINTS:
            return True
    return False
