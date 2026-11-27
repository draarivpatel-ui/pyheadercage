# Good first issues

These are bounded contributions suitable for a first pull request.

## 1. Add framework integration examples

Write small examples for common Python frameworks showing where validation belongs before a response is committed. Do not add framework dependencies.

## 2. Expand RFC test vectors

Add independently documented RFC 9110, RFC 6265, RFC 5987, and RFC 8288 vectors. Mark intentionally narrower security decisions clearly.

## 3. Improve audit explanations

Make finding messages more actionable without changing stable error codes or weakening strict defaults.

## 4. Add proxy configuration documentation

Document safe ordering for ingress proxies, application servers, and framework middleware. Include when forwarding headers may be trusted and when they must be stripped.

## 5. Add type checking coverage

Add strict type annotations or type tests without introducing runtime dependencies. `py.typed` must remain packaged.

## 6. Review filename edge cases

Expand tests for Unicode normalization, device names, trailing dots, long names, mixed separators, and encoded quotes. Do not weaken the safe fallback rules.
