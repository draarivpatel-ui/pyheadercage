"""Safe Content-Disposition filename encoding."""
from __future__ import annotations

import re
import unicodedata
from urllib.parse import quote_from_bytes

from .errors import HeaderCageError
from .validation import validate_header_value, validate_header_name

MAX_FILENAME_BYTES = 512
MAX_FALLBACK_LENGTH = 100
_DISPOSITION_TYPES = frozenset(("attachment", "inline"))
_SAFE_FALLBACK_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._-")
_RESERVED_DEVICE_NAMES = frozenset(
    ("con", "prn", "aux", "nul")
    + tuple("com%d" % index for index in range(1, 10))
    + tuple("lpt%d" % index for index in range(1, 10))
)
_ATTR_SAFE = "!#$&+-.^_`|~"


def _split_filename(filename: object) -> str:
    if not isinstance(filename, str):
        raise HeaderCageError("invalid_filename", "filename must be a string")
    if not filename:
        raise HeaderCageError("invalid_filename", "filename must be non-empty")
    if len(filename.encode("utf-8")) > MAX_FILENAME_BYTES:
        raise HeaderCageError("invalid_filename", "filename exceeds the length limit")
    for char in filename:
        codepoint = ord(char)
        if codepoint < 0x20 or codepoint == 0x7F or unicodedata.category(char) == "Cf":
            raise HeaderCageError("invalid_filename", "filename contains a control or invisible formatting character")
    basename = re.split(r"[\\/]+", filename)[-1]
    if not basename:
        raise HeaderCageError("invalid_filename", "filename must not end in a path separator")
    return basename


def _ascii_fallback(basename: str, fallback: str) -> str:
    if not isinstance(fallback, str) or not fallback:
        raise HeaderCageError("invalid_filename", "fallback filename must be a non-empty string")
    chars = []
    for char in basename:
        if char in _SAFE_FALLBACK_CHARS:
            chars.append(char)
        elif ord(char) < 128:
            chars.append("_")
        else:
            chars.append("_")
    candidate = "".join(chars).strip(" .")
    while ".." in candidate:
        candidate = candidate.replace("..", "_")
    candidate = candidate.strip(" .")
    if not candidate:
        safe_default = "".join(char if char in _SAFE_FALLBACK_CHARS else "_" for char in fallback).strip(" .")
        candidate = safe_default or "download"
    candidate = candidate[:MAX_FALLBACK_LENGTH].strip(" .")
    if not candidate:
        candidate = "download"
    device_stem = candidate.lower().split(".", 1)[0].rstrip(" .")
    if device_stem in _RESERVED_DEVICE_NAMES:
        candidate = "_" + candidate
    return candidate


def _quote_ascii(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def encode_rfc5987_value(value: str) -> str:
    """Encode a string using RFC 5987 attr-char percent encoding."""
    if not isinstance(value, str):
        raise HeaderCageError("invalid_filename", "RFC 5987 input must be a string")
    return quote_from_bytes(value.encode("utf-8"), safe=_ATTR_SAFE)


def content_disposition(filename: object, *, disposition_type: str = "attachment", fallback: str = "download") -> str:
    """Return a safe Content-Disposition header value.

    Path separators are never emitted in the ASCII fallback. The fallback is
    restricted to printable ASCII and cannot contain quotes, backslashes,
    semicolons, traversal separators, or control characters. The original
    filename is carried in ``filename*`` using RFC 5987 percent encoding, so
    quote and separator injection cannot alter the header structure.
    """
    if disposition_type not in _DISPOSITION_TYPES:
        raise HeaderCageError("invalid_disposition", "disposition type must be attachment or inline")
    basename = _split_filename(filename)
    safe_fallback = _ascii_fallback(basename, fallback)
    encoded = encode_rfc5987_value(basename)
    value = "%s; filename=\"%s\"; filename*=UTF-8''%s" % (
        disposition_type,
        _quote_ascii(safe_fallback),
        encoded,
    )
    validate_header_value(value)
    return value


def content_disposition_header(filename: object, *, disposition_type: str = "attachment", fallback: str = "download") -> tuple:
    """Return ``("Content-Disposition", value)`` for framework adapters."""
    name = validate_header_name("Content-Disposition")
    return name, content_disposition(filename, disposition_type=disposition_type, fallback=fallback)
