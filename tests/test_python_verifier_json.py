#!/usr/bin/env python3
"""Regression tests for the JSON verifiers/python/verify.py refuses to load:
a fixture holding NaN, Infinity or -Infinity as a value is not RFC 8259 JSON,
so the verifier prints a parse error and exits 1, as the Go verifier does.
TestNonJSONNumberIsALoadError in verifiers/go/verify_test.go builds the same
cases and expects the same lines.

Each test runs the verifier as a command over an edited copy of the valid
fixture in a temporary directory. The tracked files are never modified. The
verifier needs the cryptography package, and the tests are skipped without it.

Usage:
    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

if importlib.util.find_spec("cryptography") is None:
    raise unittest.SkipTest("the cryptography package is not installed")

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY = REPO_ROOT / "verifiers" / "python" / "verify.py"
VALID = REPO_ROOT / "fixtures" / "challenge-response-valid.json"

NON_JSON_NUMBERS = (
    ("NaN", "invalid character 'N' looking for beginning of value"),
    ("Infinity", "invalid character 'I' looking for beginning of value"),
    ("-Infinity", "invalid character 'I' in numeric literal"),
)


def with_member(member: str) -> str:
    """The valid fixture with member, as written, after the last member of
    its top-level object."""
    text = VALID.read_text(encoding="utf-8")
    if not text.endswith("\n}\n"):
        raise AssertionError("the fixture does not end with the } of its top-level object")
    return text[: -len("\n}\n")] + ",\n  " + member + "\n}\n"


def run_verifier(text: str) -> tuple[Path, subprocess.CompletedProcess[str]]:
    """verify.py run over a file holding text, with the file's path."""
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "fixture.json"
        path.write_text(text, encoding="utf-8")
        return path, subprocess.run(
            [sys.executable, str(VERIFY), str(path)], capture_output=True, encoding="utf-8", check=False
        )


class NonJSONNumberTest(unittest.TestCase):
    def test_is_a_load_error(self) -> None:
        for literal, problem in NON_JSON_NUMBERS:
            for name, text in (
                ("the whole file", literal),
                ("a member no check reads", with_member(f'"note": {literal}')),
                ("a nested value", with_member(f'"note": [{{"a": {literal}}}]')),
                ("a repeated member", with_member(f'"a": 1, "a": {literal}')),
            ):
                with self.subTest(name, literal=literal):
                    path, run = run_verifier(text)
                    self.assertEqual(
                        run.stdout,
                        f"FAIL  {path}\n       parse error: {problem}\n\nsummary: 0 pass, 1 fail (1 fixtures)\n",
                    )
                    self.assertEqual((run.returncode, run.stderr), (1, ""))

    def test_the_same_names_in_a_string_load(self) -> None:
        path, run = run_verifier(with_member('"note": ["NaN", "Infinity", "-Infinity"]'))
        self.assertTrue(run.stdout.startswith(f"PASS  {path}\n"), run.stdout)
        self.assertEqual((run.returncode, run.stderr), (0, ""))


if __name__ == "__main__":
    unittest.main()
