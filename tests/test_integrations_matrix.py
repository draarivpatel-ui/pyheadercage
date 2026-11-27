"""Generated filename, cookie, Vary, Link, and proxy-boundary matrix tests."""
from __future__ import annotations

import unittest

from pyheadercage import (
    assert_no_forwarded_headers,
    build_link_value,
    build_set_cookie,
    build_vary,
    connection_nominated_headers,
    content_disposition,
    find_forwarded_headers,
    parse_link_value,
    parse_set_cookie,
    parse_vary,
    strip_untrusted_headers,
    validate_header_value,
    validate_link_value,
    validate_set_cookie,
    validate_vary,
)

from helpers import add_generated_test, expect_error


class TestIntegrationMatrix(unittest.TestCase):
    pass


class TestIntegrationBehavior(unittest.TestCase):
    def test_content_disposition_ascii(self):
        value = content_disposition("report.pdf")
        self.assertIn('filename="report.pdf"', value)
        self.assertIn("filename*=UTF-8''report.pdf", value)
        validate_header_value(value)

    def test_content_disposition_unicode_uses_rfc5987(self):
        value = content_disposition("café report.pdf")
        self.assertIn('filename="caf_ report.pdf"', value)
        self.assertIn("caf%C3%A9%20report.pdf", value)

    def test_set_cookie_roundtrip(self):
        value = build_set_cookie("__Host-session", "opaque-random-value", samesite="Strict")
        parsed = parse_set_cookie(value)
        self.assertEqual(parsed["name"], "__Host-session")
        self.assertTrue(parsed["secure"])
        self.assertTrue(parsed["httponly"])
        self.assertEqual(parsed["samesite"], "Strict")

    def test_vary_roundtrip(self):
        value = build_vary(["Accept-Encoding", "Accept-Language"])
        self.assertEqual(parse_vary(value), ("Accept-Encoding", "Accept-Language"))

    def test_link_roundtrip(self):
        value = build_link_value([("/app.css", "preload", {"as": "style"})])
        parsed = parse_link_value(value)
        self.assertEqual(parsed[0]["uri"], "/app.css")
        self.assertEqual(parsed[0]["rel"], ("preload",))
        self.assertEqual(parsed[0]["params"]["as"], "style")

    def test_proxy_strip_connection_nominated(self):
        stripped = strip_untrusted_headers({
            "Host": "example.com",
            "Connection": "X-Hop",
            "X-Hop": "bad",
            "X-Forwarded-For": "198.51.100.1",
            "Accept": "application/json",
        })
        self.assertEqual(stripped, {"Host": "example.com", "Accept": "application/json"})

    def test_windows_device_names_are_reserved_with_extensions(self):
        for name in ("COM1.txt", "lpt9.PNG", "nul.tar.gz", "con .txt"):
            value = content_disposition(name)
            fallback = value.split('filename="', 1)[1].split('"', 1)[0]
            self.assertTrue(fallback.startswith("_"), (name, fallback))

    def test_filename_rejects_unicode_format_controls(self):
        for name in ("evil\u202etxt", "zero\u200bwidth.txt", "bidi\u2066name.pdf", "bom\ufeffname.pdf"):
            expect_error(self, lambda: content_disposition(name), "invalid_filename")


def _make_filename_valid(name):
    def test(self):
        value = content_disposition(name)
        validate_header_value(value)
        self.assertTrue(value.startswith("attachment; filename=\""))
        self.assertNotIn("\r", value)
        self.assertNotIn("\n", value)
    return test


VALID_FILENAMES = [
    "report.pdf", "a.txt", "data.csv", "image.png", "archive.tar.gz", "café.pdf",
    "report final.pdf", "hello world.txt", "file_01.bin", "file-02.bin", "x" * 100,
    "reports/2026/final.pdf", "folder\\windows.txt", "mixed/path\\name.txt", "éèê.txt",
    "日本語.txt", "emoji-😀.txt", "100%.txt", "a+b.txt", "a&b.txt",
]

for index, name in enumerate(VALID_FILENAMES):
    add_generated_test(TestIntegrationMatrix, "test_filename_valid_%02d" % index, _make_filename_valid(name))


def _make_filename_adversarial(name):
    def test(self):
        value = content_disposition(name)
        validate_header_value(value)
        fallback = value.split('filename="', 1)[1].split('"', 1)[0]
        self.assertNotIn("/", fallback)
        self.assertNotIn("\\", fallback)
        self.assertNotIn('"', fallback)
        self.assertNotIn(";", fallback)
        self.assertNotIn("..", fallback)
    return test


ADVERSARIAL_FILENAMES = [
    "../../etc/passwd", "..\\..\\windows\\system.ini", "../secret.txt", "..\\secret.txt",
    "....//....//x.txt", "..../x.txt", "evil\";x=.txt", "evil\\;x=.txt", "evil/.txt",
    ".../.../x", "..hidden", "....", "..", ".", "a/b/..", "path/../../file",
    "quote\"inside.txt", "semi;inside.txt", "percent%inside.txt", "CON", "con", "NUL",
    "COM1", "LPT9", " trailing.txt ", ".hidden.txt",
]

for index, name in enumerate(ADVERSARIAL_FILENAMES):
    add_generated_test(TestIntegrationMatrix, "test_filename_adversarial_%02d" % index, _make_filename_adversarial(name))


def _make_filename_control(cp):
    def test(self):
        expect_error(self, lambda: content_disposition("a" + chr(cp) + "b.txt"), "invalid_filename")
    return test


for cp in list(range(0, 32)) + [127]:
    add_generated_test(TestIntegrationMatrix, "test_filename_control_%03d" % cp, _make_filename_control(cp))


INVALID_FILENAMES = ["", "/", "\\", "a/", "a\\", None, 0, 1, True, [], {}, object(), "x" * 600]

for index, name in enumerate(INVALID_FILENAMES):
    def make_invalid_filename(name):
        def test(self):
            expect_error(self, lambda: content_disposition(name), "invalid_filename")
        return test
    add_generated_test(TestIntegrationMatrix, "test_filename_invalid_%02d" % index, make_invalid_filename(name))


def _make_cookie_valid(index):
    def test(self):
        name = "session%d" % index
        value = "value-%d" % index
        rendered = build_set_cookie(name, value, max_age=3600, priority="High")
        validate_set_cookie(rendered)
        parsed = parse_set_cookie(rendered)
        self.assertEqual(parsed["name"], name)
        self.assertEqual(parsed["value"], value)
        self.assertEqual(parsed["max-age"], 3600)
    return test


for index in range(30):
    add_generated_test(TestIntegrationMatrix, "test_cookie_valid_%02d" % index, _make_cookie_valid(index))


def _make_cookie_name(name, valid):
    def test(self):
        def run():
            return build_set_cookie(name, "value")
        if valid:
            validate_set_cookie(run())
        else:
            expect_error(self, run, "invalid_cookie_name")
    return test


VALID_COOKIE_NAMES = ["a", "A", "session", "session-id", "a!b", "a#b", "a$b", "a%b", "a&b", "a'b", "a*b", "a+b", "a.b", "a^b", "a_b", "a`b", "a|b", "a~b"]
INVALID_COOKIE_NAMES = ["", "a b", "a;b", "a,b", "a=b", "a\"b", "a\\b", "é", "a\nb", "a\x00b", None, 123, "x" * 300]

for index, name in enumerate(VALID_COOKIE_NAMES):
    add_generated_test(TestIntegrationMatrix, "test_cookie_name_valid_%02d" % index, _make_cookie_name(name, True))
for index, name in enumerate(INVALID_COOKIE_NAMES):
    add_generated_test(TestIntegrationMatrix, "test_cookie_name_invalid_%02d" % index, _make_cookie_name(name, False))


def _make_cookie_value(value, valid):
    def test(self):
        def run():
            return build_set_cookie("session", value)
        if valid:
            validate_set_cookie(run())
        else:
            expect_error(self, run, "invalid_cookie_value")
    return test


VALID_COOKIE_VALUES = ["", "abc", "opaque-random-value", "a=b", "a:b", "a@b", "a[b", "a]b", "1234567890"]
INVALID_COOKIE_VALUES = ["a b", "a;b", "a,b", "a\"b", "a\\b", "a\nb", "a\rb", "a\x00b", "é", None, 123, "x" * 5000]

for index, value in enumerate(VALID_COOKIE_VALUES):
    add_generated_test(TestIntegrationMatrix, "test_cookie_value_valid_%02d" % index, _make_cookie_value(value, True))
for index, value in enumerate(INVALID_COOKIE_VALUES):
    add_generated_test(TestIntegrationMatrix, "test_cookie_value_invalid_%02d" % index, _make_cookie_value(value, False))


COOKIE_ATTRIBUTE_ERRORS = [
    ({"domain": "bad_domain"}, "invalid_cookie_domain"),
    ({"domain": "localhost"}, "invalid_cookie_domain"),
    ({"domain": "example.com."}, "invalid_cookie_domain"),
    ({"path": "relative"}, "invalid_cookie_path"),
    ({"path": "/bad;path"}, "invalid_cookie_path"),
    ({"path": "/bad\n"}, "invalid_cookie_path"),
    ({"samesite": "invalid"}, "invalid_cookie_attribute"),
    ({"samesite": "None", "secure": False}, "invalid_cookie_attribute"),
    ({"max_age": -1}, "invalid_cookie_attribute"),
    ({"max_age": 1.5}, "invalid_cookie_attribute"),
    ({"expires": "not a date"}, "invalid_cookie_expires"),
    ({"priority": "Critical"}, "invalid_cookie_attribute"),
    ({"partitioned": True, "secure": False}, "invalid_cookie_attribute"),
]

for index, (kwargs, code) in enumerate(COOKIE_ATTRIBUTE_ERRORS):
    def make_cookie_attribute(kwargs, code):
        def test(self):
            expect_error(self, lambda: build_set_cookie("session", "value", **kwargs), code)
        return test
    add_generated_test(TestIntegrationMatrix, "test_cookie_attribute_%02d" % index, make_cookie_attribute(kwargs, code))


COOKIE_PREFIX_ERRORS = [
    ("__Host-session", {"secure": False}),
    ("__Host-session", {"path": "/account"}),
    ("__Host-session", {"domain": "example.com"}),
    ("__Secure-session", {"secure": False}),
]

for index, (name, kwargs) in enumerate(COOKIE_PREFIX_ERRORS):
    def make_cookie_prefix(name, kwargs):
        def test(self):
            expect_error(self, lambda: build_set_cookie(name, "value", **kwargs), "invalid_cookie_prefix")
        return test
    add_generated_test(TestIntegrationMatrix, "test_cookie_prefix_%02d" % index, make_cookie_prefix(name, kwargs))


def _make_vary_valid(fields):
    def test(self):
        value = build_vary(fields)
        self.assertEqual(validate_vary(value), value)
        self.assertEqual(len(parse_vary(value)), len(fields))
    return test


VARY_VALID = [
    ["Accept"], ["Accept-Encoding"], ["Accept-Language"], ["Accept-Encoding", "Accept-Language"],
    ["Origin"], ["Origin", "Accept-Encoding"], ["X-Custom"], ["A", "B", "C"],
]
for index, fields in enumerate(VARY_VALID):
    add_generated_test(TestIntegrationMatrix, "test_vary_valid_%02d" % index, _make_vary_valid(fields))


VARY_INVALID = [
    [], ["*","Accept"], ["Accept", "accept"], ["Bad Name"], [""], ["A", ""], None, "Accept",
    ["A"] * 33, [None], [123], ["A\n"],
]
for index, fields in enumerate(VARY_INVALID):
    def make_vary_invalid(fields):
        def test(self):
            try:
                build_vary(fields)
            except Exception as exc:
                self.assertIn(getattr(exc, "code", ""), ("invalid_vary", "invalid_name"))
            else:
                self.fail("expected invalid Vary")
        return test
    add_generated_test(TestIntegrationMatrix, "test_vary_invalid_%02d" % index, make_vary_invalid(fields))


def _make_link_valid(uri, rel, params=None):
    def test(self):
        entry = (uri, rel, params) if params else (uri, rel)
        value = build_link_value([entry])
        validate_link_value(value)
        parsed = parse_link_value(value)
        self.assertEqual(parsed[0]["uri"], uri)
    return test


LINK_VALID = [
    ("/app.css", "preload", {"as": "style"}),
    ("/app.js", "preload", {"as": "script"}),
    ("https://example.com/x", "preconnect", None),
    ("/page2", "next", None),
    ("/feed", "alternate", {"type": "application/rss+xml"}),
    ("/a,b", "x-test", None),
    ("/a;b", "x-test", None),
    ("/docs", ["help", "alternate"], None),
]
for index, (uri, rel, params) in enumerate(LINK_VALID):
    add_generated_test(TestIntegrationMatrix, "test_link_valid_%02d" % index, _make_link_valid(uri, rel, params))


LINK_INVALID_INPUTS = [
    [], [("/x",)], [("/x", "rel", "not-a-map")], [("", "rel")], [(None, "rel")],
    [("/x", "")], [("/x", "bad rel")], [("/x", "rel", {"bad name": "x"})],
    [("/x", "rel", {"x": "bad\nvalue"})], [("/x space", "rel")], [("/x\n", "rel")],
    [("/x<", "rel")], [("/x>", "rel")], [("/x\"", "rel")],
]

for index, entries in enumerate(LINK_INVALID_INPUTS):
    def make_link_invalid(entries):
        def test(self):
            expect_error(self, lambda: build_link_value(entries), "invalid_link")
        return test
    add_generated_test(TestIntegrationMatrix, "test_link_input_invalid_%02d" % index, make_link_invalid(entries))


LINK_MALFORMED_VALUES = [
    "", "x", "</>", "<>", "<x>", "<x>; rel=\"\"",
    "<x>; rel=\"preload\",", "<x>; rel=\"preload\";;as=style",
    "<x>; rel=\"preload\"; as", "<x>; rel=\"preload\"; as=", "<x>; rel=\"preload\"; as=\"unterminated",
    "<x>; rel=\"preload\"; rel=\"style\"", "<x>; rel=\"preload preload\"", "<x>; rel=\"preload  preload\"",
    "<x>; rel=\"preload\"; bad\\x=y", "<x>; rel=\"preload\"; x=\"bad\ty\"",
]

for index, value in enumerate(LINK_MALFORMED_VALUES):
    def make_link_malformed(value):
        def test(self):
            expect_error(self, lambda: validate_link_value(value), "invalid_link")
        return test
    add_generated_test(TestIntegrationMatrix, "test_link_malformed_%02d" % index, make_link_malformed(value))


STRIPPED_HEADERS = [
    "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer",
    "Transfer-Encoding", "Upgrade", "Proxy-Connection", "Forwarded", "X-Forwarded-For",
    "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server",
    "X-Forwarded-Prefix", "X-Real-IP", "X-Client-IP", "X-Original-Host", "X-Original-URL",
]

for index, name in enumerate(STRIPPED_HEADERS):
    def make_stripped(name):
        def test(self):
            stripped = strip_untrusted_headers({name: "value", "Accept": "application/json"})
            self.assertNotIn(name, stripped)
            self.assertEqual(stripped.get("Accept"), "application/json")
        return test
    add_generated_test(TestIntegrationMatrix, "test_strip_header_%02d" % index, make_stripped(name))


def _make_connection_token(token):
    def test(self):
        headers = {"Connection": token, token: "x", "Accept": "y"}
        self.assertIn(token.lower(), connection_nominated_headers(headers))
        self.assertNotIn(token, strip_untrusted_headers(headers))
    return test


for index, token in enumerate(["X-Hop", "X-Another", "Keep-Alive", "Upgrade", "X-1", "X-Test"]):
    add_generated_test(TestIntegrationMatrix, "test_connection_token_%02d" % index, _make_connection_token(token))


FORWARDED_DETECT_CASES = [
    {"Forwarded": "for=x"}, {"X-Forwarded-For": "x"}, {"X-Real-IP": "x"}, {"X-Client-IP": "x"},
]

for index, headers in enumerate(FORWARDED_DETECT_CASES):
    def make_forwarded_detect(headers):
        def test(self):
            self.assertEqual(len(find_forwarded_headers(headers)), 1)
            expect_error(self, lambda: assert_no_forwarded_headers(headers), "forwarded_spoofing")
        return test
    add_generated_test(TestIntegrationMatrix, "test_forwarded_detect_%02d" % index, make_forwarded_detect(headers))


PROXY_INVALID = [
    {"Bad Header": "x"}, {"X-Test": "bad\nvalue"}, {"X-Test": "bad\x00value"},
    {"Connection": ""}, {"Connection": ","}, {"Connection": "Bad Token"},
]

for index, headers in enumerate(PROXY_INVALID):
    def make_proxy_invalid(headers):
        def test(self):
            try:
                strip_untrusted_headers(headers)
            except Exception as exc:
                self.assertIn(getattr(exc, "code", ""), ("invalid_name", "crlf", "nul", "invalid_connection"))
            else:
                self.fail("expected invalid proxy headers")
        return test
    add_generated_test(TestIntegrationMatrix, "test_proxy_invalid_%02d" % index, make_proxy_invalid(headers))


if __name__ == "__main__":
    unittest.main()
