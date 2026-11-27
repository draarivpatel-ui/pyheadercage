"""Command line interface for pyheadercage."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .content_disposition import content_disposition
from .cookies import build_set_cookie, validate_set_cookie
from .errors import HeaderCageError
from .link import build_link_value, validate_link_value
from .proxy import strip_untrusted_headers
from .security import PRESETS, audit_security_headers, build_security_headers
from .validation import validate_header
from .vary import build_vary, validate_vary


def _json_print(value) -> None:
    print(json.dumps(value, sort_keys=True, separators=(",", ":")))


def _read_json_mapping(path_text: str) -> dict:
    if path_text == "-":
        raw = sys.stdin.buffer.read()
    else:
        raw = Path(path_text).read_bytes()
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HeaderCageError("invalid_input", "input must be a UTF-8 JSON object")
    if not isinstance(value, dict):
        raise HeaderCageError("invalid_input", "input must be a JSON object")
    return value


def _cmd_validate(args) -> int:
    name, value = validate_header(args.name, args.value)
    _json_print({"ok": True, "name": name, "value": value})
    return 0


def _cmd_build(args) -> int:
    headers = build_security_headers(args.preset, sensitive=args.sensitive)
    _json_print({"ok": True, "headers": headers})
    return 0


def _cmd_audit(args) -> int:
    report = audit_security_headers(_read_json_mapping(args.input), sensitive=args.sensitive)
    payload = report.as_dict()
    _json_print(payload)
    return 0 if report.ok else 1


def _cmd_filename(args) -> int:
    print(content_disposition(args.filename, disposition_type=args.type))
    return 0


def _cmd_set_cookie(args) -> int:
    value = build_set_cookie(
        args.name,
        args.value,
        domain=args.domain,
        path=args.path,
        secure=not args.no_secure,
        httponly=not args.no_httponly,
        samesite=args.samesite,
        max_age=args.max_age,
        expires=args.expires,
        partitioned=args.partitioned,
        priority=args.priority,
    )
    validate_set_cookie(value)
    print(value)
    return 0


def _cmd_vary(args) -> int:
    value = build_vary(args.fields)
    validate_vary(value)
    print(value)
    return 0


def _cmd_link(args) -> int:
    params = {}
    for item in args.param:
        if "=" not in item:
            raise HeaderCageError("invalid_input", "--param must use name=value")
        key, value = item.split("=", 1)
        params[key] = value
    entries = [(args.uri, args.rel, params)] if params else [(args.uri, args.rel)]
    value = build_link_value(entries)
    validate_link_value(value)
    print(value)
    return 0


def _cmd_strip(args) -> int:
    stripped = strip_untrusted_headers(
        _read_json_mapping(args.input),
        strip_forwarded=not args.keep_forwarded,
        strip_hop_by_hop=not args.keep_hop_by_hop,
    )
    _json_print({"ok": True, "headers": stripped})
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyheadercage",
        description="Strict HTTP header validation, response-splitting defense, security headers, and proxy stripping.",
    )
    parser.add_argument("--version", action="version", version="pyheadercage " + __version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser("validate", help="validate one header name/value pair")
    validate.add_argument("--name", required=True)
    validate.add_argument("--value", required=True)
    validate.set_defaults(func=_cmd_validate)

    build = subparsers.add_parser("build", help="build security response headers")
    build.add_argument("--preset", choices=sorted(PRESETS), default="strict")
    build.add_argument("--sensitive", action="store_true")
    build.set_defaults(func=_cmd_build)

    audit = subparsers.add_parser("audit", help="audit security headers from a JSON object")
    audit.add_argument("--input", default="-", help="JSON input file, or '-' for stdin")
    audit.add_argument("--sensitive", action="store_true")
    audit.set_defaults(func=_cmd_audit)

    filename = subparsers.add_parser("filename", help="encode a safe Content-Disposition value")
    filename.add_argument("filename")
    filename.add_argument("--type", choices=["attachment", "inline"], default="attachment")
    filename.set_defaults(func=_cmd_filename)

    cookie = subparsers.add_parser("set-cookie", help="build a hardened Set-Cookie value")
    cookie.add_argument("name")
    cookie.add_argument("value")
    cookie.add_argument("--domain")
    cookie.add_argument("--path", default="/")
    cookie.add_argument("--no-secure", action="store_true")
    cookie.add_argument("--no-httponly", action="store_true")
    cookie.add_argument("--samesite", default="Lax")
    cookie.add_argument("--max-age", type=int)
    cookie.add_argument("--expires")
    cookie.add_argument("--partitioned", action="store_true")
    cookie.add_argument("--priority")
    cookie.set_defaults(func=_cmd_set_cookie)

    vary = subparsers.add_parser("vary", help="build a Vary value")
    vary.add_argument("fields", nargs="+")
    vary.set_defaults(func=_cmd_vary)

    link = subparsers.add_parser("link", help="build one Link entry")
    link.add_argument("uri")
    link.add_argument("rel")
    link.add_argument("--param", action="append", default=[], help="additional name=value parameter")
    link.set_defaults(func=_cmd_link)

    strip = subparsers.add_parser("strip", help="strip hop-by-hop and forwarding headers from a JSON object")
    strip.add_argument("--input", default="-", help="JSON input file, or '-' for stdin")
    strip.add_argument("--keep-forwarded", action="store_true")
    strip.add_argument("--keep-hop-by-hop", action="store_true")
    strip.set_defaults(func=_cmd_strip)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except HeaderCageError as exc:
        print("error: " + exc.code, file=sys.stderr)
        return 1
    except (OSError, UnicodeError):
        print("error: input", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
