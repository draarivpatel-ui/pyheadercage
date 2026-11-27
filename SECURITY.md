# Security policy

## Supported versions

The latest release on the `main` branch is supported. Older releases receive fixes only when the maintainer explicitly backports them.

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Use GitHub Security Advisories on the repository and include:

- the affected version and commit;
- a minimal proof of concept;
- the security impact and attacker model;
- whether the issue concerns header validation, security header auditing, filenames, cookies, Vary, Link, proxy stripping, packaging, or documentation.

Do not include live cookies, session tokens, private endpoints, customer data, or personal data in a report.

## Scope

In scope:

- CR, LF, NUL, control-character, obs-fold, Unicode, bidirectional, or non-ASCII smuggling bypasses;
- header parser differentials, duplicate confusion, and proxy-boundary stripping bypasses;
- Content-Disposition traversal or quote-injection bypasses;
- Set-Cookie, Vary, or Link validation bypasses with security impact;
- package or CLI behavior that leaks sensitive header values.

Out of scope:

- compromise of a system that already controls attacker input and trusted proxy configuration;
- applications intentionally disabling validation or trusting client forwarding headers;
- denial of service that requires already trusted local access;
- discrepancies in non-security-sensitive formatting preferences.

## Response

Reports are triaged as soon as practical. Coordinated disclosure is preferred after a fix and release are available.
