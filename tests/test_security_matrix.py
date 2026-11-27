"""Security header builder and auditor matrix tests."""
from __future__ import annotations

import unittest

from pyheadercage import SecurityHeaderConfigError, audit_security_headers, build_security_headers

from helpers import add_generated_test, expect_error


class TestSecurityMatrix(unittest.TestCase):
    pass


def _strict_headers():
    return build_security_headers("strict", sensitive=True)


def codes(report):
    return {finding.code for finding in report.findings}


class TestSecurityBehavior(unittest.TestCase):
    def test_strict_build_audits_clean(self):
        report = audit_security_headers(_strict_headers(), sensitive=True)
        self.assertTrue(report.ok, [finding.as_dict() for finding in report.findings])
        self.assertEqual(report.as_dict()["errors"], 0)

    def test_api_build_audits_clean(self):
        report = audit_security_headers(build_security_headers("api"))
        self.assertTrue(report.ok, [finding.as_dict() for finding in report.findings])

    def test_relaxed_build_is_flagged_by_strict_audit(self):
        report = audit_security_headers(build_security_headers("relaxed"))
        self.assertFalse(report.ok)
        self.assertIn("short_max_age", codes(report))

    def test_sensitive_adds_no_store(self):
        headers = build_security_headers("strict", sensitive=True)
        self.assertEqual(headers["Cache-Control"], "no-store, max-age=0")
        self.assertEqual(headers["Pragma"], "no-cache")

    def test_builder_returns_fresh_mapping(self):
        first = build_security_headers("strict")
        second = build_security_headers("strict")
        first["X-New"] = "changed"
        self.assertNotIn("X-New", second)

    def test_unknown_preset_rejected(self):
        expect_error(self, lambda: build_security_headers("unknown"), "invalid_config")

    def test_valid_override(self):
        headers = build_security_headers("strict", overrides={"Referrer-Policy": "same-origin"})
        self.assertEqual(headers["Referrer-Policy"], "same-origin")

    def test_disable_known_header(self):
        headers = build_security_headers("strict", disable=["X-Frame-Options"])
        self.assertNotIn("X-Frame-Options", headers)

    def test_missing_headers_audit_not_ok(self):
        report = audit_security_headers({})
        self.assertFalse(report.ok)
        self.assertIn("missing", codes(report))

    def test_technology_disclosure_is_warning(self):
        headers = _strict_headers()
        headers["Server"] = "example-server"
        report = audit_security_headers(headers, sensitive=True)
        self.assertTrue(report.ok)
        self.assertIn("technology_disclosure", codes(report))

    def test_duplicate_csp_directive_is_an_error_and_first_directive_is_kept(self):
        headers = _strict_headers()
        headers["Content-Security-Policy"] = (
            "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "script-src 'unsafe-eval'; script-src 'none'"
        )
        report = audit_security_headers(headers, sensitive=True)
        self.assertFalse(report.ok)
        self.assertIn("duplicate_directive", codes(report))
        self.assertIn("unsafe_eval", codes(report))


def _make_valid_override(name, value):
    def test(self):
        headers = build_security_headers("strict", overrides={name: value})
        self.assertEqual(headers[name], value)
    return test


VALID_OVERRIDES = [
    ("Referrer-Policy", "same-origin"),
    ("Referrer-Policy", "strict-origin"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Embedder-Policy", "require-corp"),
    ("Cross-Origin-Resource-Policy", "same-site"),
    ("X-Frame-Options", "DENY"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("Cache-Control", "no-store"),
    ("Pragma", "no-cache"),
]

for index, (name, value) in enumerate(VALID_OVERRIDES):
    add_generated_test(TestSecurityMatrix, "test_override_valid_%02d" % index, _make_valid_override(name, value))


INVALID_BUILD_REQUESTS = [
    ({"overrides": {"Unknown-Header": "x"}}, "invalid_config"),
    ({"overrides": {"referrer-policy": "x"}}, "invalid_config"),
    ({"overrides": {"Referrer-Policy": "bad\nvalue"}}, "invalid_config"),
    ({"overrides": {"Referrer-Policy": None}}, "invalid_config"),
    ({"overrides": []}, "invalid_config"),
    ({"disable": "X-Frame-Options"}, "invalid_config"),
    ({"disable": ["Unknown-Header"]}, "invalid_config"),
    ({"disable": ["x-frame-options"]}, "invalid_config"),
]

for index, (kwargs, code) in enumerate(INVALID_BUILD_REQUESTS):
    def make_invalid_build(kwargs, code):
        def test(self):
            expect_error(self, lambda: build_security_headers("strict", **kwargs), code)
        return test
    add_generated_test(TestSecurityMatrix, "test_build_invalid_%02d" % index, make_invalid_build(kwargs, code))


def _make_audit_mutation(header, value, expected_code, sensitive=True):
    def test(self):
        headers = _strict_headers()
        if value is None:
            headers.pop(header, None)
        else:
            headers[header] = value
        report = audit_security_headers(headers, sensitive=sensitive)
        self.assertFalse(report.ok)
        self.assertIn(expected_code, codes(report))
    return test


AUDIT_MUTATIONS = [
    ("Content-Security-Policy", None, "missing"),
    ("Strict-Transport-Security", None, "missing"),
    ("X-Content-Type-Options", None, "missing"),
    ("Referrer-Policy", None, "missing"),
    ("Permissions-Policy", None, "missing"),
    ("Cross-Origin-Opener-Policy", None, "missing"),
    ("Cross-Origin-Embedder-Policy", None, "missing"),
    ("Cross-Origin-Resource-Policy", None, "missing"),
    ("Cache-Control", None, "missing"),
    ("Content-Security-Policy", "", "empty"),
    ("Content-Security-Policy", "default-src *; object-src 'none'; base-uri 'self'; frame-ancestors 'none'", "wildcard_source"),
    ("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-eval'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'", "unsafe_eval"),
    ("Content-Security-Policy", "default-src 'self'; base-uri 'self'; frame-ancestors 'none'", "object_src_not_none"),
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'", "missing_base_uri"),
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'", "missing_frame_ancestors"),
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors *", "frame_ancestors_wildcard"),
    ("Strict-Transport-Security", "max-age=100", "short_max_age"),
    ("Strict-Transport-Security", "includeSubDomains", "missing_max_age"),
    ("X-Content-Type-Options", "sniff", "invalid_value"),
    ("Referrer-Policy", "sometimes", "invalid_value"),
    ("Permissions-Policy", "", "empty"),
    ("Cross-Origin-Opener-Policy", "invalid", "invalid_value"),
    ("Cross-Origin-Embedder-Policy", "invalid", "invalid_value"),
    ("Cross-Origin-Resource-Policy", "invalid", "invalid_value"),
    ("X-Frame-Options", "ALLOWALL", "invalid_value"),
    ("Cache-Control", "private, max-age=60", "missing_no_store"),
]

for index, (header, value, code) in enumerate(AUDIT_MUTATIONS):
    add_generated_test(TestSecurityMatrix, "test_audit_mutation_%02d" % index, _make_audit_mutation(header, value, code))


def _make_hsts_age(age, ok):
    def test(self):
        headers = _strict_headers()
        headers["Strict-Transport-Security"] = "max-age=%d; includeSubDomains" % age
        report = audit_security_headers(headers, sensitive=True)
        self.assertEqual(report.ok, ok)
        if not ok:
            self.assertIn("short_max_age", codes(report))
    return test


for age in [0, 1, 86399, 86400, 2591999, 31535999]:
    add_generated_test(TestSecurityMatrix, "test_hsts_short_%08d" % age, _make_hsts_age(age, False))
for age in [31536000, 31536001, 63072000]:
    add_generated_test(TestSecurityMatrix, "test_hsts_long_%08d" % age, _make_hsts_age(age, True))


def _make_referrer(value, valid):
    def test(self):
        headers = _strict_headers()
        headers["Referrer-Policy"] = value
        report = audit_security_headers(headers, sensitive=True)
        if valid:
            self.assertNotIn("invalid_value", {finding.code for finding in report.findings if finding.header == "Referrer-Policy"})
        else:
            self.assertFalse(report.ok)
    return test


VALID_REFERRERS = [
    "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
    "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url",
]
for index, value in enumerate(VALID_REFERRERS):
    add_generated_test(TestSecurityMatrix, "test_referrer_valid_%02d" % index, _make_referrer(value, True))
for index, value in enumerate(["never", "always", "default", "", "no referrer", "NO-REFERRER"]):
    add_generated_test(TestSecurityMatrix, "test_referrer_invalid_%02d" % index, _make_referrer(value, False))


if __name__ == "__main__":
    unittest.main()
