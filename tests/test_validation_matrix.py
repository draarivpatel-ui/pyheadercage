"""Generated RFC 9110 header validation and smuggling matrix tests."""
from __future__ import annotations

import unittest

from pyheadercage import (
    BIDI_CODEPOINTS,
    ZERO_WIDTH_CODEPOINTS,
    has_forbidden_unicode,
    is_valid_header_name,
    is_valid_header_value,
    validate_header,
    validate_header_name,
    validate_header_value,
    validate_headers,
)

from helpers import add_generated_test, expect_error


class TestValidationMatrix(unittest.TestCase):
    pass


class TestValidationBehavior(unittest.TestCase):
    def test_empty_value_is_valid(self):
        self.assertEqual(validate_header_value(""), "")

    def test_tab_is_valid_inside_value(self):
        self.assertEqual(validate_header_value("a\tb"), "a\tb")

    def test_validate_header_returns_pair(self):
        self.assertEqual(validate_header("X-Test", "value"), ("X-Test", "value"))

    def test_mapping_headers_validate_in_order(self):
        pairs = validate_headers({"A-One": "1", "B-Two": "2"})
        self.assertEqual(pairs, (("A-One", "1"), ("B-Two", "2")))

    def test_iterable_pairs_validate(self):
        pairs = validate_headers([("X-One", "1"), ("X-Two", "2")])
        self.assertEqual(len(pairs), 2)

    def test_is_valid_helpers(self):
        self.assertTrue(is_valid_header_name("X-Test"))
        self.assertFalse(is_valid_header_name("Bad Name"))
        self.assertTrue(is_valid_header_value("plain"))
        self.assertFalse(is_valid_header_value("bad\nvalue"))

    def test_has_forbidden_unicode(self):
        self.assertFalse(has_forbidden_unicode("ascii"))
        self.assertTrue(has_forbidden_unicode("café"))
        self.assertTrue(has_forbidden_unicode("a" + chr(0x202E) + "b"))
        self.assertTrue(has_forbidden_unicode(None))


def _make_valid_name(name):
    def test(self):
        self.assertEqual(validate_header_name(name), name)
    return test


VALID_NAMES = [
    "a", "A", "z", "Z", "0", "9", "X", "x-a", "X-A-1", "Accept",
    "Content-Type", "Strict-Transport-Security", "X-Content-Type-Options",
    "Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Resource-Policy", "Permissions-Policy", "Referrer-Policy",
    "Content-Security-Policy", "Cache-Control", "Set-Cookie", "Vary", "Link",
    "a!b", "a#b", "a$b", "a%b", "a&b", "a'b", "a*b", "a+b", "a-b", "a.b",
    "a^b", "a_b", "a`b", "a|b", "a~b", "A1", "1A", "x0-9z_Z",
]

for index, name in enumerate(VALID_NAMES):
    add_generated_test(TestValidationMatrix, "test_name_valid_%02d" % index, _make_valid_name(name))


for index in range(26):
    add_generated_test(TestValidationMatrix, "test_name_alpha_%02d" % index, _make_valid_name("X" + chr(65 + index) + "9"))


for index in range(32):
    add_generated_test(TestValidationMatrix, "test_name_length_%02d" % index, _make_valid_name("x" * (index + 1)))


INVALID_NAMES = [
    "", " ", "a b", "a:b", "a/b", "a\\b", "a(b", "a)b", "a,b", "a;b",
    "a<b", "a>b", "a?b", "a@b", "a[b", "a]b", "a{b", "a}b", "a\"b",
    "a=b", "a\tb", "a\nb", "a\rb", "a\x00b", "é", "xé", "café", "a" * 129,
    None, 0, 1, True, False, [], {}, object(), b"x-test",
]

for index, name in enumerate(INVALID_NAMES):
    def make_invalid_name(name):
        def test(self):
            expect_error(self, lambda: validate_header_name(name), "invalid_name")
        return test
    add_generated_test(TestValidationMatrix, "test_name_invalid_%02d" % index, make_invalid_name(name))


def _make_name_control(cp):
    def test(self):
        expect_error(self, lambda: validate_header_name("a" + chr(cp) + "b"), "invalid_name")
    return test


for cp in list(range(0, 32)) + [127] + list(range(128, 160)):
    add_generated_test(TestValidationMatrix, "test_name_control_%03d" % cp, _make_name_control(cp))


def _make_valid_value(value):
    def test(self):
        self.assertEqual(validate_header_value(value), value)
    return test


for cp in range(0x20, 0x7F):
    char = chr(cp)
    add_generated_test(TestValidationMatrix, "test_value_printable_%03d" % cp, _make_valid_value("a" + char + "b"))


VALID_VALUES = [
    "", "plain", "a b", "a\tb", "!#$%&'()*+,-./0123456789:;<=>?@",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~",
    "max-age=31536000; includeSubDomains", "default-src 'self'; object-src 'none'",
    "no-store, max-age=0", "attachment; filename=\"report.pdf\"",
]

for index, value in enumerate(VALID_VALUES):
    add_generated_test(TestValidationMatrix, "test_value_valid_%02d" % index, _make_valid_value(value))


def _make_invalid_value(value, code):
    def test(self):
        expect_error(self, lambda: validate_header_value(value), code)
    return test


add_generated_test(TestValidationMatrix, "test_value_control_nul", _make_invalid_value("a\x00b", "nul"))
for cp in list(range(1, 9)) + [11, 12] + list(range(14, 32)) + [127]:
    add_generated_test(TestValidationMatrix, "test_value_control_%03d" % cp, _make_invalid_value("a" + chr(cp) + "b", "control_character"))


for cp in range(0x80, 0xA0):
    add_generated_test(TestValidationMatrix, "test_value_c1_nonascii_%03d" % cp, _make_invalid_value("a" + chr(cp) + "b", "non_ascii"))


for cp in sorted(BIDI_CODEPOINTS):
    add_generated_test(TestValidationMatrix, "test_value_bidi_%04x" % cp, _make_invalid_value("a" + chr(cp) + "b", "bidi"))


for cp in sorted(ZERO_WIDTH_CODEPOINTS):
    add_generated_test(TestValidationMatrix, "test_value_zero_width_%04x" % cp, _make_invalid_value("a" + chr(cp) + "b", "unicode_smuggling"))


NONASCII_VALUES = ["é", "café", "aéb", "snowman-☃", "emoji-\U0001f600", "\u00a0", "\u2007", "\u202f"]

for index, value in enumerate(NONASCII_VALUES):
    add_generated_test(TestValidationMatrix, "test_value_nonascii_%02d" % index, _make_invalid_value(value, "non_ascii"))


CRLF_VALUES = ["\r", "\n", "\r\n", "a\r\nb", "a\rb", "a\nb", "a\r\n b", "a\r\n\tb", "\r\n ", "\r\n\t"]

for index, value in enumerate(CRLF_VALUES):
    add_generated_test(TestValidationMatrix, "test_value_crlf_%02d" % index, _make_invalid_value(value, "crlf"))


INVALID_VALUE_TYPES = [None, 0, 1, True, False, [], {}, object(), b"value", bytearray(b"value")]

for index, value in enumerate(INVALID_VALUE_TYPES):
    add_generated_test(TestValidationMatrix, "test_value_type_%02d" % index, _make_invalid_value(value, "invalid_value"))


def _make_value_length(length, valid):
    def test(self):
        value = "x" * length
        if valid:
            self.assertEqual(validate_header_value(value), value)
        else:
            expect_error(self, lambda: validate_header_value(value), "value_too_long")
    return test


for length in [1, 10, 100, 1024, 4096, 8192]:
    add_generated_test(TestValidationMatrix, "test_value_length_valid_%04d" % length, _make_value_length(length, True))
for length in [8193, 8194, 9000, 20000]:
    add_generated_test(TestValidationMatrix, "test_value_length_invalid_%04d" % length, _make_value_length(length, False))


DUPLICATE_CASES = [
    [("X-One", "1"), ("x-one", "2")],
    [("Host", "a"), ("host", "b")],
    [("X-One", "1"), ("X-One", "1")],
    [("A", "1"), ("B", "2"), ("a", "3")],
]

for index, pairs in enumerate(DUPLICATE_CASES):
    def make_duplicate(pairs):
        def test(self):
            expect_error(self, lambda: validate_headers(pairs), "duplicate_header")
            self.assertEqual(len(validate_headers(pairs, allow_duplicates=True)), len(pairs))
        return test
    add_generated_test(TestValidationMatrix, "test_duplicate_%02d" % index, make_duplicate(pairs))


INVALID_HEADER_COLLECTIONS = [
    None, 0, 1, True, False, "x", b"x", object(),
    [("A",)], [("A", "1", "extra")], [("A", "1"), ("B",)], [["A"]],
    [(None, "1")], [("A", None)], [("A A", "1")], [("A", "bad\n")],
]

for index, collection in enumerate(INVALID_HEADER_COLLECTIONS):
    def make_invalid_collection(collection):
        def test(self):
            try:
                validate_headers(collection)
            except Exception as exc:
                self.assertIn(getattr(exc, "code", ""), ("invalid_headers", "invalid_name", "invalid_value", "crlf"))
            else:
                self.fail("expected invalid headers")
        return test
    add_generated_test(TestValidationMatrix, "test_collection_invalid_%02d" % index, make_invalid_collection(collection))


if __name__ == "__main__":
    unittest.main()
