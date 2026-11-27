"""Safe RFC 8288 Link header construction and validation."""
from __future__ import annotations

from typing import Iterable, List, Mapping, Optional, Tuple

from .errors import HeaderCageError
from .validation import TOKEN_CHARS, validate_header_value

MAX_LINK_ENTRIES = 32
MAX_LINK_PARAMS = 16


def _validate_token(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise HeaderCageError("invalid_link", field + " must be a non-empty token")
    for char in value:
        if char not in TOKEN_CHARS:
            raise HeaderCageError("invalid_link", field + " contains a character outside the token set")
    return value


def validate_link_uri(uri: object) -> str:
    """Validate the URI reference inside one angle-bracket Link target."""
    if not isinstance(uri, str) or not uri:
        raise HeaderCageError("invalid_link", "Link URI must be non-empty text")
    if len(uri) > 2048:
        raise HeaderCageError("invalid_link", "Link URI exceeds the length limit")
    for char in uri:
        codepoint = ord(char)
        if codepoint < 0x21 or codepoint == 0x7F or codepoint > 0x7E:
            raise HeaderCageError("invalid_link", "Link URI contains whitespace, control, or non-ASCII characters")
        if char in '<>"':
            raise HeaderCageError("invalid_link", "Link URI contains an unsafe delimiter")
    return uri


def _split_quoted(value: str, delimiter: str) -> List[str]:
    parts = []
    start = 0
    in_angle = False
    in_quote = False
    escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if in_quote and char == "\\":
            escaped = True
            continue
        if char == '"' and not in_angle:
            in_quote = not in_quote
            continue
        if not in_quote:
            if char == "<":
                if in_angle:
                    raise HeaderCageError("invalid_link", "Link value contains nested angle brackets")
                in_angle = True
            elif char == ">":
                if not in_angle:
                    raise HeaderCageError("invalid_link", "Link value contains an unmatched closing bracket")
                in_angle = False
            elif char == delimiter and not in_angle:
                parts.append(value[start:index])
                start = index + 1
    if escaped or in_quote or in_angle:
        raise HeaderCageError("invalid_link", "Link value has unterminated quoting or angle brackets")
    parts.append(value[start:])
    return parts


def _parse_quoted_text(text: str) -> str:
    if len(text) < 2 or not text.startswith('"') or not text.endswith('"'):
        raise HeaderCageError("invalid_link", "quoted Link parameter is malformed")
    body = text[1:-1]
    output = []
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            index += 1
            if index >= len(body):
                raise HeaderCageError("invalid_link", "quoted Link parameter ends in an escape")
            char = body[index]
        codepoint = ord(char)
        if codepoint < 0x20 or codepoint == 0x7F or codepoint > 0x7E:
            raise HeaderCageError("invalid_link", "quoted Link parameter contains an unsafe character")
        output.append(char)
        index += 1
    return "".join(output)


def _parse_parameter(chunk: str) -> Tuple[str, str]:
    if "=" not in chunk:
        raise HeaderCageError("invalid_link", "Link parameter is missing a value")
    name, raw_value = chunk.split("=", 1)
    name = _validate_token(name.strip(), "Link parameter name")
    raw_value = raw_value.strip()
    if not raw_value:
        raise HeaderCageError("invalid_link", "Link parameter value is empty")
    if raw_value.startswith('"'):
        value = _parse_quoted_text(raw_value)
    else:
        for char in raw_value:
            if char in TOKEN_CHARS or char in "%/:?#[]@!$&'()*+,;=.-_~":
                continue
            raise HeaderCageError("invalid_link", "unquoted Link parameter contains an unsafe character")
        value = raw_value
    return name.lower(), value


def parse_link_value(value: object) -> Tuple[dict, ...]:
    """Parse and strictly validate a Link header value."""
    if not isinstance(value, str) or not value.strip():
        raise HeaderCageError("invalid_link", "Link value must be non-empty text")
    validate_header_value(value)
    entries = _split_quoted(value, ",")
    if len(entries) > MAX_LINK_ENTRIES:
        raise HeaderCageError("invalid_link", "Link value contains too many entries")
    output = []
    for raw_entry in entries:
        entry = raw_entry.strip()
        if not entry:
            raise HeaderCageError("invalid_link", "Link value contains an empty entry")
        if not entry.startswith("<"):
            raise HeaderCageError("invalid_link", "Link target must start with an angle bracket")
        closing = entry.find(">")
        if closing <= 1:
            raise HeaderCageError("invalid_link", "Link target is missing a closing bracket")
        uri = validate_link_uri(entry[1:closing])
        remainder = entry[closing + 1:]
        if not remainder.startswith(";"):
            raise HeaderCageError("invalid_link", "Link entry requires parameters including rel")
        parameter_chunks = _split_quoted(remainder[1:], ";")
        if len(parameter_chunks) > MAX_LINK_PARAMS:
            raise HeaderCageError("invalid_link", "Link entry contains too many parameters")
        params = {}
        for raw_param in parameter_chunks:
            chunk = raw_param.strip()
            if not chunk:
                raise HeaderCageError("invalid_link", "Link entry contains an empty parameter")
            name, param_value = _parse_parameter(chunk)
            if name in params:
                raise HeaderCageError("invalid_link", "Link entry contains a duplicate parameter")
            params[name] = param_value
        if "rel" not in params:
            raise HeaderCageError("invalid_link", "Link entry is missing rel")
        relations = params["rel"].split(" ")
        if not relations or any(not item for item in relations):
            raise HeaderCageError("invalid_link", "Link rel contains malformed spacing")
        seen_relations = set()
        for relation in relations:
            _validate_token(relation, "Link relation")
            lowered = relation.lower()
            if lowered in seen_relations:
                raise HeaderCageError("invalid_link", "Link rel contains a duplicate relation")
            seen_relations.add(lowered)
        output.append({"uri": uri, "rel": tuple(relations), "params": params})
    return tuple(output)


def validate_link_value(value: object) -> str:
    """Return a valid Link header value unchanged or raise."""
    parse_link_value(value)
    return value  # type: ignore[return-value]


def _quote_parameter(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_link_value(entries: Iterable[object]) -> str:
    """Build a validated Link value from ``(uri, rel, params)`` entries.

    ``rel`` may be a token or an iterable of tokens. Parameter values are
    emitted as quoted strings after printable-ASCII validation and escaping.
    """
    if isinstance(entries, (str, bytes)):
        raise HeaderCageError("invalid_link", "entries must be an iterable of Link entries")
    try:
        raw_entries = list(entries)  # type: ignore[arg-type]
    except TypeError:
        raise HeaderCageError("invalid_link", "entries must be an iterable of Link entries")
    if not raw_entries:
        raise HeaderCageError("invalid_link", "Link requires at least one entry")
    if len(raw_entries) > MAX_LINK_ENTRIES:
        raise HeaderCageError("invalid_link", "Link contains too many entries")
    rendered_entries = []
    for item in raw_entries:
        params_input: Optional[Mapping[str, object]] = None
        if isinstance(item, Mapping):
            uri = item.get("uri")
            rel = item.get("rel")
            extra = item.get("params")
            if extra is not None and not isinstance(extra, Mapping):
                raise HeaderCageError("invalid_link", "Link params must be a mapping")
            params_input = extra
        elif isinstance(item, (tuple, list)) and len(item) in (2, 3):
            uri, rel = item[0], item[1]
            if len(item) == 3:
                if not isinstance(item[2], Mapping):
                    raise HeaderCageError("invalid_link", "Link params must be a mapping")
                params_input = item[2]
        else:
            raise HeaderCageError("invalid_link", "each Link entry must be a mapping or pair")
        checked_uri = validate_link_uri(uri)
        if isinstance(rel, str):
            relation_values = [rel]
        else:
            try:
                relation_values = list(rel)  # type: ignore[arg-type]
            except TypeError:
                raise HeaderCageError("invalid_link", "Link rel must be a token or iterable of tokens")
        if not relation_values or len(relation_values) > 16:
            raise HeaderCageError("invalid_link", "Link rel must contain 1 to 16 relations")
        relations = []
        seen_relations = set()
        for relation in relation_values:
            token = _validate_token(relation, "Link relation")
            lowered = token.lower()
            if lowered in seen_relations:
                raise HeaderCageError("invalid_link", "Link rel contains a duplicate relation")
            seen_relations.add(lowered)
            relations.append(token)
        rendered = "<" + checked_uri + ">; rel=" + _quote_parameter(" ".join(relations))
        if params_input:
            if len(params_input) > MAX_LINK_PARAMS - 1:
                raise HeaderCageError("invalid_link", "Link entry contains too many parameters")
            seen_params = {"rel"}
            for key, parameter_value in params_input.items():
                name = _validate_token(key, "Link parameter name")
                lowered = name.lower()
                if lowered in seen_params:
                    raise HeaderCageError("invalid_link", "Link entry contains a duplicate parameter")
                seen_params.add(lowered)
                if not isinstance(parameter_value, str):
                    parameter_value = str(parameter_value)
                for char in parameter_value:
                    codepoint = ord(char)
                    if codepoint < 0x20 or codepoint == 0x7F or codepoint > 0x7E:
                        raise HeaderCageError("invalid_link", "Link parameter contains an unsafe character")
                rendered += "; " + name + "=" + _quote_parameter(parameter_value)
        rendered_entries.append(rendered)
    output = ", ".join(rendered_entries)
    validate_link_value(output)
    return output


def link_header(entries: Iterable[object]) -> tuple:
    """Return ``("Link", value)`` for framework adapters."""
    return "Link", build_link_value(entries)
