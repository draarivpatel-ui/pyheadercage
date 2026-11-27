# pyheadercage

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/draarivpatel-ui/pyheadercage/badge)](https://securityscorecards.dev/viewer/?uri=github.com/draarivpatel-ui/pyheadercage)

Zero-dependency HTTP security header and response-splitting firewall for Python 3.9 and newer.

pyheadercage treats header input as hostile input. It strictly validates RFC 9110 header names and ASCII-safe values, blocks CR/LF/NUL/control/obs-fold/bidirectional/non-ASCII smuggling, builds and audits security response headers (including duplicate CSP directives), encodes download filenames without traversal, invisible-format-control, device-name, or quote injection, validates Set-Cookie, Vary, and Link values, and strips hop-by-hop plus client-controlled forwarding headers at proxy boundaries.

## Install

```sh
python3 -m pip install pyheadercage
```

Python 3.9 or newer is required. Runtime code uses only the Python standard library.

## Strict header validation

```python
from pyheadercage import validate_header, validate_headers

name, value = validate_header("X-Example", "safe-value")
pairs = validate_headers({
    "Content-Type": "application/json",
    "X-Request-Id": "req-123",
})
```

Header names must be RFC 9110 tokens. Values are limited to horizontal tab and printable ASCII. CR, LF, NUL, other C0 controls, DEL, obs-fold material, bidirectional controls, zero-width characters, and non-ASCII bytes are rejected. Duplicate case-insensitive names are rejected unless the caller explicitly opts into header-specific combination handling.

The validators reject rather than sanitize. Sanitizing attacker-controlled headers can accidentally turn two different inputs into the same output and hide a security boundary violation.

## Security response headers

```python
from pyheadercage import audit_security_headers, build_security_headers

headers = build_security_headers("strict", sensitive=True)
report = audit_security_headers(headers, sensitive=True)
print(report.ok)
```

Presets are `strict`, `api`, and `relaxed`. The builder covers Content-Security-Policy, HSTS, Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy, Cross-Origin-Resource-Policy, Permissions-Policy, Referrer-Policy, X-Content-Type-Options, frame protection, DNS prefetch control, and no-store cache policy for sensitive responses.

The auditor reports machine-readable findings for missing, weak, malformed, or unsafe values. Error-severity findings make `report.ok` false. Warnings identify weakened but syntactically valid choices and technology disclosure headers.

## Safe download filenames

```python
from pyheadercage import content_disposition

value = content_disposition("reports/2026/invoice-final.pdf")
```

The output has an ASCII `filename=` fallback and an RFC 5987 `filename*` value. Path separators, traversal, quotes, backslashes, semicolons, control characters, and device names cannot alter the fallback or the header structure. Unicode filenames are preserved in `filename*` through UTF-8 percent encoding.

## Set-Cookie validation

```python
from pyheadercage import build_set_cookie, validate_set_cookie

cookie = build_set_cookie(
    "__Host-session",
    "opaque-random-value",
    samesite="Strict",
)
validate_set_cookie(cookie)
```

The builder defaults to Secure, HttpOnly, SameSite=Lax, and Path=/. It enforces `__Host-` and `__Secure-` invariants, SameSite=None plus Secure, bounded values, valid domains and paths, HTTP-date Expires, known attributes only, duplicate attribute rejection, and printable header output.

## Vary and Link

```python
from pyheadercage import build_link_value, build_vary

vary = build_vary(["Accept-Encoding", "Accept-Language"])
link = build_link_value([
    ("/app.css", "preload", {"as": "style"}),
])
```

`Vary` validation rejects empty fields, duplicates, and mixed `*` combinations. `Link` validation requires angle-bracket targets, one `rel` parameter per entry, bounded entries and parameters, valid tokens, balanced quoting, and ASCII-safe output.

## Proxy boundary stripping

```python
from pyheadercage import strip_untrusted_headers

safe = strip_untrusted_headers({
    "Host": "example.com",
    "Connection": "X-Evil",
    "X-Evil": "injected-hop-by-hop",
    "X-Forwarded-For": "203.0.113.10",
    "Forwarded": "for=attacker",
})
```

The stripper removes the fixed hop-by-hop set, every header nominated by Connection, and client-controlled forwarding metadata such as Forwarded, X-Forwarded-*, X-Real-IP, and X-Client-IP. It validates before stripping so malformed or smuggled input cannot pass through because a removal rule missed it.

Only trust forwarding headers that were written by your own trusted proxy layer. `assert_no_forwarded_headers` is available for endpoints that must reject client-supplied forwarding metadata outright.

## CLI

```sh
pyheadercage validate --name X-Example --value safe-value
pyheadercage build --preset strict --sensitive
pyheadercage audit --input headers.json --sensitive
pyheadercage filename report.pdf
pyheadercage set-cookie session opaque-random-value
pyheadercage vary Accept-Encoding Accept-Language
pyheadercage link /app.css preload --param as=style
pyheadercage strip --input incoming.json
python3 -m pyheadercage --version
```

Validation and audit failures exit 1 with stable error codes. Input and file usage failures exit 2.

## Examples

See `examples/security_headers.py`, `examples/safe_download.py`, and `examples/proxy_strip.py`.

## Security boundary

This library validates and constructs header values. It does not replace TLS, correct HTTP server parsing, framework-specific duplicate handling, or a trusted proxy configuration. Applications must still reject ambiguous requests before they reach application logic.

## License

MIT
