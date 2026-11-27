#!/usr/bin/env python3
"""Encode a Unicode download name without path or quote injection."""

from pyheadercage import content_disposition


def main() -> int:
    value = content_disposition("reports/2026/café summary.pdf")
    print(value)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
