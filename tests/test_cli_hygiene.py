"""CLI behavior, packaging metadata, and repository hygiene tests."""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import run_cli

ROOT = Path(__file__).resolve().parents[1]


class TestCli(unittest.TestCase):
    def test_version_exits_zero(self):
        result = run_cli(["--version"], cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        self.assertIn(b"pyheadercage 1.0.0", result.stdout)

    def test_usage_exits_two(self):
        self.assertEqual(run_cli([], cwd=ROOT).returncode, 2)

    def test_validate_success(self):
        result = run_cli(["validate", "--name", "X-Test", "--value", "safe"], cwd=ROOT)
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout.decode())["ok"])

    def test_validate_crlf_rejected(self):
        result = run_cli(["validate", "--name", "X-Test", "--value", "bad\nvalue"], cwd=ROOT)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"crlf", result.stderr)

    def test_build_sensitive(self):
        result = run_cli(["build", "--preset", "strict", "--sensitive"], cwd=ROOT)
        self.assertEqual(result.returncode, 0)
        headers = json.loads(result.stdout.decode())["headers"]
        self.assertEqual(headers["Cache-Control"], "no-store, max-age=0")

    def test_audit_clean_and_bad(self):
        good = run_cli(["build", "--preset", "strict", "--sensitive"], cwd=ROOT)
        headers = json.loads(good.stdout.decode())["headers"]
        payload = json.dumps(headers).encode()
        clean = run_cli(["audit", "--sensitive"], input_bytes=payload, cwd=ROOT)
        self.assertEqual(clean.returncode, 0, clean.stderr.decode())
        bad = run_cli(["audit"], input_bytes=b"{}", cwd=ROOT)
        self.assertEqual(bad.returncode, 1)

    def test_filename_cli(self):
        result = run_cli(["filename", "report.pdf"], cwd=ROOT)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'filename="report.pdf"', result.stdout)

    def test_cookie_vary_link_and_strip_cli(self):
        cookie = run_cli(["set-cookie", "session", "opaque-random-value"], cwd=ROOT)
        self.assertEqual(cookie.returncode, 0, cookie.stderr.decode())
        self.assertIn(b"Secure", cookie.stdout)
        vary = run_cli(["vary", "Accept-Encoding", "Accept-Language"], cwd=ROOT)
        self.assertEqual(vary.returncode, 0)
        self.assertIn(b"Accept-Encoding, Accept-Language", vary.stdout)
        link = run_cli(["link", "/app.css", "preload", "--param", "as=style"], cwd=ROOT)
        self.assertEqual(link.returncode, 0, link.stderr.decode())
        self.assertIn(b'rel="preload"', link.stdout)
        strip = run_cli(["strip"], input_bytes=b'{"X-Forwarded-For":"198.51.100.1","Accept":"application/json"}', cwd=ROOT)
        self.assertEqual(strip.returncode, 0)
        self.assertEqual(json.loads(strip.stdout.decode())["headers"], {"Accept": "application/json"})


class TestRepositoryHygiene(unittest.TestCase):
    def tracked_files(self):
        result = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        output = []
        for item in result.stdout.split(b"\x00"):
            if item:
                relative = item.decode("utf-8")
                normalized = relative.replace("\\", "/")
                if "__pycache__" not in normalized and not normalized.endswith((".pyc", ".pyo")) and not normalized.startswith(".git/"):
                    output.append(relative)
        return output

    def read_tracked(self, relative):
        return (ROOT / relative).read_bytes()

    def test_index_is_populated(self):
        self.assertGreater(len(self.tracked_files()), 20)

    def test_no_em_or_en_dashes_in_tracked_files(self):
        bad = []
        for relative in self.tracked_files():
            data = self.read_tracked(relative)
            if b"\xe2\x80\x94" in data or b"\xe2\x80\x93" in data:
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_no_local_user_paths_in_tracked_files(self):
        needle = ("/" + "Users" + "/").encode()
        bad = [relative for relative in self.tracked_files() if needle in self.read_tracked(relative)]
        self.assertEqual(bad, [])

    def test_no_coauthored_trailer_in_tracked_files(self):
        needle = ("Co-" + "Authored" + "-By:").encode()
        bad = [relative for relative in self.tracked_files() if needle in self.read_tracked(relative)]
        self.assertEqual(bad, [])

    def test_no_common_personal_mailbox_patterns_in_tracked_files(self):
        patterns = [
            re.compile(rb"@" + b"gmail\.com", re.IGNORECASE),
            re.compile(rb"@" + b"googlemail\.com", re.IGNORECASE),
            re.compile(rb"@" + b"outlook\.com", re.IGNORECASE),
            re.compile(rb"@" + b"hotmail\.com", re.IGNORECASE),
        ]
        bad = []
        for relative in self.tracked_files():
            data = self.read_tracked(relative)
            if any(pattern.search(data) for pattern in patterns):
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_no_tracked_bytecode_or_build_output(self):
        bad = []
        for relative in self.tracked_files():
            normalized = relative.replace("\\", "/")
            if "__pycache__" in normalized or normalized.endswith((".pyc", ".pyo")) or normalized.startswith(("build/", "dist/")) or ".egg-info/" in normalized:
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_tracked_text_files_lf_only(self):
        bad = []
        for relative in self.tracked_files():
            data = self.read_tracked(relative)
            if b"\x00" not in data and b"\r" in data:
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_tests_do_not_contain_complete_vendor_token_fixture_literals(self):
        patterns = [
            re.compile(rb"A" + b"KIA[0-9A-Z]{16}"),
            re.compile(rb"g" + b"hp_[A-Za-z0-9]{20,}"),
            re.compile(rb"github" + b"_pat_[A-Za-z0-9_]{20,}"),
            re.compile(rb"s" + b"k_(live|test)_[A-Za-z0-9]{10,}"),
            re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,}"),
        ]
        bad = []
        for relative in self.tracked_files():
            if relative.startswith("tests/") and relative.endswith(".py") and any(pattern.search(self.read_tracked(relative)) for pattern in patterns):
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_pyproject_has_zero_runtime_dependencies(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", text)
        self.assertIn('version = "1.0.0"', text)
        self.assertIn('requires-python = ">=3.9"', text)
        self.assertIn('pyheadercage = "pyheadercage.cli:main"', text)

    def test_publish_workflow_is_release_only_oidc(self):
        text = (ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8")
        self.assertIn("types: [published]", text)
        self.assertIn("id-token: write", text)
        self.assertIn("environment:", text)
        self.assertNotIn("workflow_dispatch", text)

    def test_ci_matrix_covers_python_39_through_313(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"%s"' % version, text)
        self.assertIn("ubuntu-24.04", text)

    def test_distribution_checker_examples_and_py_typed_exist(self):
        self.assertTrue((ROOT / "scripts/check_dist.py").is_file())
        self.assertTrue((ROOT / "src/pyheadercage/py.typed").is_file())
        for name in ("security_headers.py", "safe_download.py", "proxy_strip.py"):
            self.assertTrue((ROOT / "examples" / name).is_file())

    def test_unittest_suite_has_at_least_600_tests(self):
        suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))

        def count_tests(item):
            if isinstance(item, unittest.TestSuite):
                return sum(count_tests(child) for child in item)
            return 1

        self.assertGreaterEqual(count_tests(suite), 600)


if __name__ == "__main__":
    unittest.main()
