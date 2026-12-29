#!/usr/bin/env python3
"""Tests that run verifiers/python/verify.py over the shipped fixtures.

The Go verifier's verdicts on fixtures/ are checked by `go test ./...`.
These tests do the same for the Python reference verifier, so a change that
moves one of its verdicts fails
`python3 -m unittest discover -s tests -p 'test_*.py'`.

ShippedFixturesTest points the verifier at fixtures/ and expects one result
for each `*.json` file directly in it, none of them a FAIL, and exit code 0.

LoadErrorFixturesTest passes each file under fixtures/load-errors/ on its
own and expects the verifier to refuse to load it: exit code 1 and the line
docs/checks.md gives for that file in the table of its "Load-error fixtures"
section. The lines are read from that table, so the table has to have one
row for each file in the directory.

LayoutRowTest reads the repository layout block of docs/how-it-works.md,
whose row for tests/ must say that this file runs the Python verifier over
both directories. scripts/docs_check.py reads only the path that opens a
row, so nothing else holds the row's description to the folder.

The verifier runs as a command, with the interpreter that runs the tests.
The tracked files are read and never modified, and nothing here uses the
network. The verifier needs the cryptography package: where it cannot be
imported, the two classes that run the verifier are skipped.

Usage:
    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY = REPO_ROOT / "verifiers" / "python" / "verify.py"
FIXTURES = REPO_ROOT / "fixtures"
LOAD_ERRORS = FIXTURES / "load-errors"
CHECKS_DOC = REPO_ROOT / "docs" / "checks.md"
LAYOUT_DOC = REPO_ROOT / "docs" / "how-it-works.md"

try:
    # The two names verify.py imports from the package.
    from cryptography.exceptions import InvalidSignature  # noqa: F401
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: F401
except ImportError as err:
    NO_CRYPTOGRAPHY = (
        f"the cryptography package cannot be imported ({err}), and verifiers/python/verify.py needs it"
    )
else:
    NO_CRYPTOGRAPHY = ""

# The line that opens a fixture's block in the verifier's output.
RESULT = re.compile(r"^(PASS|FAIL|SKIP)  (.+)$", re.M)
SECTION = re.compile(r"^## Load-error fixtures\n(.*?)(?=^## )", re.M | re.S)
TABLE_ROW = re.compile(r"^\| `([^`|]+\.json)` \| `([^`]+)` \|$", re.M)
LAYOUT_BLOCK = re.compile(r"^## Repository layout\n+```[^\n]*\n(.*?)^```", re.M | re.S)


def run_verifier(path: Path) -> subprocess.CompletedProcess[str]:
    """verify.py run over path, a fixture file or a directory of them."""
    return subprocess.run(
        [sys.executable, str(VERIFY), str(path)],
        capture_output=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        check=False,
    )


def load_error_lines() -> dict[str, str]:
    """The line docs/checks.md says both verifiers print, by file name."""
    section = SECTION.search(CHECKS_DOC.read_text(encoding="utf-8"))
    if section is None:
        raise AssertionError("docs/checks.md has no 'Load-error fixtures' section")
    rows = TABLE_ROW.findall(section[1])
    lines = dict(rows)
    if len(lines) != len(rows):
        raise AssertionError("docs/checks.md names a load-error fixture in two rows")
    return lines


@unittest.skipIf(NO_CRYPTOGRAPHY, NO_CRYPTOGRAPHY)
class ShippedFixturesTest(unittest.TestCase):
    def test_every_fixture_has_a_result_and_none_fails(self) -> None:
        paths = sorted(FIXTURES.glob("*.json"))
        count = len(paths)
        self.assertGreater(count, 0, "no *.json file in fixtures/")
        run = run_verifier(FIXTURES)
        self.assertEqual((run.returncode, run.stderr), (0, ""), run.stdout)
        results = RESULT.findall(run.stdout)
        self.assertEqual([path for _, path in results], [str(p) for p in paths])
        self.assertEqual([path for status, path in results if status == "FAIL"], [])
        self.assertTrue(
            run.stdout.endswith(f"\n\nsummary: {count} pass, 0 fail ({count} fixtures)\n"),
            run.stdout[-200:],
        )


@unittest.skipIf(NO_CRYPTOGRAPHY, NO_CRYPTOGRAPHY)
class LoadErrorFixturesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.paths = sorted(LOAD_ERRORS.glob("*.json"))
        self.assertGreater(len(self.paths), 0, "no *.json file in fixtures/load-errors/")

    def test_the_catalogue_has_a_row_for_each_file(self) -> None:
        self.assertEqual(sorted(load_error_lines()), [p.name for p in self.paths])

    def test_each_file_alone_fails_to_load_with_its_line(self) -> None:
        lines = load_error_lines()
        for path in self.paths:
            with self.subTest(path.name):
                self.assertIn(path.name, lines, "docs/checks.md has no row for this file")
                run = run_verifier(path)
                self.assertEqual(
                    run.stdout,
                    f"FAIL  {path}\n       {lines[path.name]}\n\nsummary: 0 pass, 1 fail (1 fixtures)\n",
                )
                self.assertEqual((run.returncode, run.stderr), (1, ""))

    def test_a_run_over_the_directory_fails_every_file(self) -> None:
        count = len(self.paths)
        run = run_verifier(LOAD_ERRORS)
        self.assertEqual((run.returncode, run.stderr), (1, ""), run.stdout)
        self.assertEqual(RESULT.findall(run.stdout), [("FAIL", str(p)) for p in self.paths])
        self.assertTrue(
            run.stdout.endswith(f"\n\nsummary: 0 pass, {count} fail ({count} fixtures)\n"),
            run.stdout[-200:],
        )


class LayoutRowTest(unittest.TestCase):
    def test_layout_block_says_tests_run_the_python_verifier_over_the_fixtures(self) -> None:
        block = LAYOUT_BLOCK.search(LAYOUT_DOC.read_text(encoding="utf-8"))
        self.assertIsNotNone(block, "docs/how-it-works.md has no repository layout block")
        rows = [line for line in block[1].splitlines() if line.split(" ", 1)[0] == "tests/"]
        self.assertEqual(len(rows), 1, rows)
        described = rows[0].partition(" ")[2].strip()
        self.assertIn(Path(__file__).name, described)
        self.assertIn("Python verifier over fixtures/ and fixtures/load-errors/", described)


if __name__ == "__main__":
    unittest.main()
