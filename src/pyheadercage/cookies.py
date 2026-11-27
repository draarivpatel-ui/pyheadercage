"""Strict Set-Cookie construction and validation."""
from __future__ import annotations

import re
from email.utils import parsedate_tz
from typing import Dict, Optional

from .errors import HeaderCageError
from .validation import TOKEN_CHARS, validate_header_value

_DOMAIN_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_MAX_AGE_RE = re.compile(r"\A[0-9]+\Z")
_ALLOWED_ATTRIBUTES = frozenset(("domain", "path", "max-age", "expires", "secure", "httponly", "samesite", "partitioned", "priority"))
_PRIORITIES = frozenset(("low", "medium", "high"))


def validate_cookie_name(name: object) -> str:
    """Validate a cookie name as an RFC token."""
    if not isinstance(name, str) or not name:
        raise HeaderCageError("invalid_cookie_name", "cookie name must be a non-empty string")
    if len(name) > 256:
        raise HeaderCageError("invalid_cookie_name", "cookie name exceeds the length limit")
    for char in name:
        if char not in TOKEN_CHARS:
            raise HeaderCageError("invalid_cookie_name", "cookie name contains a character outside the token set")
    return name


def _is_cookie_octet(char: str) -> bool:
    codepoint = ord(char)
    return (
        codepoint == 0x21
        or 0x23 <= codepoint <= 0x2B
        or 0x2D <= codepoint <= 0x3A
        or 0x3C <= codepoint <= 0x5B
        or 0x5D <= codepoint <= 0x7E
    )


def validate_cookie_value(value: object) -> str:
    """Validate a cookie value using the RFC 6265 cookie-octet grammar."""
    if not isinstance(value, str):
        raise HeaderCageError("invalid_cookie_value", "cookie value must be a string")
    if len(value) > 4096:
        raise HeaderCageError("invalid_cookie_value", "cookie value exceeds the length limit")
    for char in value:
        if not _is_cookie_octet(char):
            raise HeaderCageError("invalid_cookie_value", "cookie value contains a character outside the cookie-octet set")
    return value


def _validate_domain(domain: object) -> str:
    if not isinstance(domain, str) or not domain.strip():
        raise HeaderCageError("invalid_cookie_domain", "cookie domain must be a non-empty string")
    value = domain.strip().lower()
    if value.startswith("."):
        value = value[1:]
    if not value or len(value) > 253 or value.endswith(".") or not value.isascii():
        raise HeaderCageError("invalid_cookie_domain", "cookie domain is malformed")
    labels = value.split(".")
    if len(labels) < 2:
        raise HeaderCageError("invalid_cookie_domain", "cookie domain must contain at least two labels")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise HeaderCageError("invalid_cookie_domain", "cookie domain contains an invalid label")
    return value


def _validate_path(path: object) -> str:
    if not isinstance(path, str) or not path:
        raise HeaderCageError("invalid_cookie_path", "cookie path must be a non-empty string")
    if not path.startswith("/"):
        raise HeaderCageError("invalid_cookie_path", "cookie path must start with a slash")
    if ";" in path or any(ord(char) < 0x20 or ord(char) == 0x7F or ord(char) > 0x7E for char in path):
        raise HeaderCageError("invalid_cookie_path", "cookie path contains an unsafe character")
    return path


def _validate_expires(expires: object) -> str:
    if not isinstance(expires, str) or not expires:
        raise HeaderCageError("invalid_cookie_expires", "cookie expires must be non-empty text")
    validate_header_value(expires, max_length=128)
    if ";" in expires or parsedate_tz(expires) is None:
        raise HeaderCageError("invalid_cookie_expires", "cookie expires must be a valid HTTP date")
    return expires


def build_set_cookie(
    name: object,
    value: object,
    *,
    domain: Optional[str] = None,
    path: str = "/",
    secure: bool = True,
    httponly: bool = True,
    samesite: str = "Lax",
    max_age: Optional[int] = None,
    expires: Optional[str] = None,
    partitioned: bool = False,
    priority: Optional[str] = None,
) -> str:
    """Serialize one hardened Set-Cookie header value.

    Defaults enforce Secure, HttpOnly, SameSite=Lax, and Path=/. ``__Host-``
    cookies require Secure, Path=/, and no Domain. ``__Secure-`` cookies and
    SameSite=None require Secure. Partitioned cookies also require Secure.
    """
    if not isinstance(secure, bool) or not isinstance(httponly, bool) or not isinstance(partitioned, bool):
        raise HeaderCageError("invalid_cookie_attribute", "secure, httponly, and partitioned must be booleans")
    checked_name = validate_cookie_name(name)
    checked_value = validate_cookie_value(value)

    if checked_name.startswith("__Host-"):
        if not secure:
            raise HeaderCageError("invalid_cookie_prefix", "__Host- cookies require Secure")
        if path != "/":
            raise HeaderCageError("invalid_cookie_prefix", "__Host- cookies require Path=/")
        if domain is not None:
            raise HeaderCageError("invalid_cookie_prefix", "__Host- cookies must not set Domain")
    if checked_name.startswith("__Secure-") and not secure:
        raise HeaderCageError("invalid_cookie_prefix", "__Secure- cookies require Secure")

    if not isinstance(samesite, str):
        raise HeaderCageError("invalid_cookie_attribute", "SameSite must be text")
    same = samesite.lower()
    if same not in ("lax", "strict", "none"):
        raise HeaderCageError("invalid_cookie_attribute", "SameSite must be Lax, Strict, or None")
    if same == "none" and not secure:
        raise HeaderCageError("invalid_cookie_attribute", "SameSite=None requires Secure")
    if partitioned and not secure:
        raise HeaderCageError("invalid_cookie_attribute", "Partitioned cookies require Secure")

    parts = [checked_name + "=" + checked_value]
    if domain is not None:
        parts.append("Domain=" + _validate_domain(domain))
    parts.append("Path=" + _validate_path(path))
    if max_age is not None:
        if not isinstance(max_age, int) or isinstance(max_age, bool) or max_age < 0 or max_age > 2 ** 63 - 1:
            raise HeaderCageError("invalid_cookie_attribute", "Max-Age must be a non-negative int64")
        parts.append("Max-Age=" + str(max_age))
    if expires is not None:
        parts.append("Expires=" + _validate_expires(expires))
    parts.append("SameSite=" + {"lax": "Lax", "strict": "Strict", "none": "None"}[same])
    if priority is not None:
        if not isinstance(priority, str) or priority.lower() not in _PRIORITIES:
            raise HeaderCageError("invalid_cookie_attribute", "Priority must be Low, Medium, or High")
        parts.append("Priority=" + priority.capitalize())
    if secure:
        parts.append("Secure")
    if httponly:
        parts.append("HttpOnly")
    if partitioned:
        parts.append("Partitioned")
    output = "; ".join(parts)
    validate_header_value(output)
    return output


def parse_set_cookie(header: object) -> Dict[str, object]:
    """Parse and strictly validate one Set-Cookie header value."""
    if not isinstance(header, str) or not header:
        raise HeaderCageError("invalid_set_cookie", "Set-Cookie value must be non-empty text")
    validate_header_value(header)
    chunks = header.split(";")
    if any(not chunk.strip() for chunk in chunks):
        raise HeaderCageError("invalid_set_cookie", "Set-Cookie contains an empty attribute")
    first = chunks[0].strip()
    if "=" not in first:
        raise HeaderCageError("invalid_set_cookie", "Set-Cookie lacks a name/value pair")
    name, value = first.split("=", 1)
    result: Dict[str, object] = {
        "name": validate_cookie_name(name.strip()),
        "value": validate_cookie_value(value.strip()),
        "secure": False,
        "httponly": False,
        "partitioned": False,
    }
    seen = set()
    for raw_chunk in chunks[1:]:
        chunk = raw_chunk.strip()
        key, separator, attribute_value = chunk.partition("=")
        attribute = key.lower()
        if attribute not in _ALLOWED_ATTRIBUTES:
            raise HeaderCageError("invalid_set_cookie", "Set-Cookie contains an unknown attribute")
        if attribute in seen:
            raise HeaderCageError("invalid_set_cookie", "Set-Cookie contains a duplicate attribute")
        seen.add(attribute)
        if attribute in ("secure", "httponly", "partitioned"):
            if separator:
                raise HeaderCageError("invalid_set_cookie", "boolean cookie attributes must not have values")
            result[attribute] = True
        elif not separator:
            raise HeaderCageError("invalid_set_cookie", "cookie attribute is missing a value")
        elif attribute == "domain":
            result[attribute] = _validate_domain(attribute_value)
        elif attribute == "path":
            result[attribute] = _validate_path(attribute_value)
        elif attribute == "max-age":
            if not _MAX_AGE_RE.match(attribute_value) or len(attribute_value) > 19:
                raise HeaderCageError("invalid_cookie_attribute", "Max-Age must be a non-negative int64")
            result[attribute] = int(attribute_value)
        elif attribute == "expires":
            result[attribute] = _validate_expires(attribute_value)
        elif attribute == "samesite":
            if attribute_value.lower() not in ("lax", "strict", "none"):
                raise HeaderCageError("invalid_cookie_attribute", "SameSite must be Lax, Strict, or None")
            result[attribute] = attribute_value.capitalize()
        elif attribute == "priority":
            if attribute_value.lower() not in _PRIORITIES:
                raise HeaderCageError("invalid_cookie_attribute", "Priority must be Low, Medium, or High")
            result[attribute] = attribute_value.capitalize()

    name_text = result["name"]
    secure = bool(result["secure"])
    if isinstance(name_text, str) and name_text.startswith("__Host-"):
        if not secure or result.get("path") != "/" or "domain" in result:
            raise HeaderCageError("invalid_cookie_prefix", "__Host- cookie invariants are not satisfied")
    if isinstance(name_text, str) and name_text.startswith("__Secure-") and not secure:
        raise HeaderCageError("invalid_cookie_prefix", "__Secure- cookie requires Secure")
    if result.get("samesite") == "None" and not secure:
        raise HeaderCageError("invalid_cookie_attribute", "SameSite=None requires Secure")
    if result.get("partitioned") and not secure:
        raise HeaderCageError("invalid_cookie_attribute", "Partitioned cookies require Secure")
    return result


def validate_set_cookie(header: object) -> str:
    """Return a valid Set-Cookie header value unchanged or raise."""
    parse_set_cookie(header)
    return header  # type: ignore[return-value]
