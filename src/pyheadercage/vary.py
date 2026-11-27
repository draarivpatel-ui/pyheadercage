"""Safe Vary header construction and validation."""
from __future__ import annotations

from typing import Iterable, Tuple

from .errors import HeaderCageError
from .validation import validate_header_name, validate_header_value

MAX_VARY_FIELDS = 32


def build_vary(fields: Iterable[object]) -> str:
    """Build a canonical comma-separated Vary value from validated names."""
    if isinstance(fields, (str, bytes)):
        raise HeaderCageError("invalid_vary", "fields must be an iterable of header names")
    try:
        values = list(fields)  # type: ignore[arg-type]
    except TypeError:
        raise HeaderCageError("invalid_vary", "fields must be an iterable of header names")
    if not values:
        raise HeaderCageError("invalid_vary", "Vary requires at least one field")
    if len(values) > MAX_VARY_FIELDS:
        raise HeaderCageError("invalid_vary", "Vary contains too many fields")
    if values == ["*"]:
        return "*"
    output = []
    seen = set()
    for value in values:
        name = validate_header_name(value)
        if name == "*":
            raise HeaderCageError("invalid_vary", "Vary * must be the only field")
        lowered = name.lower()
        if lowered in seen:
            raise HeaderCageError("invalid_vary", "Vary contains a duplicate field")
        seen.add(lowered)
        output.append(name)
    result = ", ".join(output)
    validate_header_value(result)
    return result


def parse_vary(value: object) -> Tuple[str, ...]:
    """Parse and validate a Vary value, returning field names."""
    if not isinstance(value, str) or not value.strip():
        raise HeaderCageError("invalid_vary", "Vary value must be non-empty text")
    validate_header_value(value, max_length=1024)
    chunks = value.split(",")
    if len(chunks) > MAX_VARY_FIELDS:
        raise HeaderCageError("invalid_vary", "Vary contains too many fields")
    fields = []
    for chunk in chunks:
        field = chunk.strip()
        if not field:
            raise HeaderCageError("invalid_vary", "Vary contains an empty field")
        fields.append(field)
    if "*" in fields:
        if fields != ["*"]:
            raise HeaderCageError("invalid_vary", "Vary * must be the only field")
        return ("*",)
    seen = set()
    output = []
    for field in fields:
        validate_header_name(field)
        lowered = field.lower()
        if lowered in seen:
            raise HeaderCageError("invalid_vary", "Vary contains a duplicate field")
        seen.add(lowered)
        output.append(field)
    return tuple(output)


def validate_vary(value: object) -> str:
    """Return a valid Vary value unchanged or raise."""
    parse_vary(value)
    return value  # type: ignore[return-value]
