#!/usr/bin/env python3
"""Build and audit strict security response headers."""

from pyheadercage import audit_security_headers, build_security_headers


def main() -> int:
    headers = build_security_headers("strict", sensitive=True)
    report = audit_security_headers(headers, sensitive=True)
    print("headers", len(headers), "ok", report.ok, "findings", len(report.findings))
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
