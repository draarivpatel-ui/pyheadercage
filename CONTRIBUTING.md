# Contributing

## Development setup

Use Python 3.9 or newer. The package has no runtime dependencies.

```sh
git clone https://github.com/draarivpatel-ui/pyheadercage.git
cd pyheadercage
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Rules for changes

- Keep runtime code standard-library only.
- Reject malformed input rather than repairing it silently.
- Preserve strict ASCII-only header value behavior unless a security-reviewed RFC exception is added.
- Never strip a malformed header and call the result safe; validate before stripping.
- Keep lengths, entry counts, parameter counts, and duplicate behavior bounded.
- Add regression tests for every security fix.
- Do not commit live cookies, tokens, private endpoints, personal data, or generated build output.

## Verification before a pull request

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 examples/security_headers.py
python3 examples/safe_download.py
python3 examples/proxy_strip.py
python3 -m pip install build
python3 -m build
python3 scripts/check_dist.py dist
```

Remove `build/`, `dist/`, `*.egg-info`, and `__pycache__` directories after local verification.

## Commit and pull request expectations

Keep changes focused. Explain the security invariant that changed, cite the tests that prove it, and describe any compatibility impact. A pull request must pass the Python 3.9 through 3.13 CI matrix.
