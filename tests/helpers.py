"""Shared unittest helpers for pyheadercage."""
from __future__ import annotations

import os
import subprocess
import sys

from pyheadercage import HeaderCageError


def add_generated_test(cls, name, func):
    if hasattr(cls, name):
        raise RuntimeError("duplicate generated test name: " + name)
    setattr(cls, name, func)


def expect_error(testcase, fn, code):
    try:
        fn()
    except HeaderCageError as exc:
        testcase.assertEqual(exc.code, code)
        return exc
    testcase.fail("expected " + code)


def run_cli(args, input_bytes=None, cwd=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = "src"
    return subprocess.run(
        [sys.executable, "-m", "pyheadercage"] + list(args),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=env,
        check=False,
    )
