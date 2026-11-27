#!/usr/bin/env python3
"""Strip hop-by-hop and client-controlled forwarding headers."""

from pyheadercage import strip_untrusted_headers


def main() -> int:
    incoming = {
        "Host": "example.com",
        "Connection": "X-Hop",
        "X-Hop": "remove-me",
        "X-Forwarded-For": "198.51.100.20",
        "Forwarded": "for=198.51.100.20",
        "Accept": "application/json",
    }
    stripped = strip_untrusted_headers(incoming)
    print("remaining", sorted(stripped))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
