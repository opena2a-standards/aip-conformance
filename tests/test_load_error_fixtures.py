#!/usr/bin/env python3
"""Test that verifiers/python/verify.py refuses every fixture under
fixtures/load-errors/, at any depth.

LoadErrorFixturesTest in test_python_verifier.py holds the files directly in
that directory to the lines docs/checks.md gives for them. It does not look
into a subdirectory, and neither does the verifier when it is given a
directory. This test walks the whole folder and passes each `*.json` file it
finds to the verifier on its own, expecting exit code 1 and a FAIL result,
never a PASS.

The verifier is started by run_verifier of test_python_verifier.py, and the
test is skipped where that file skips its own: without the cryptography
package. The tracked files are read and never modified.

Usage:
    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import unittest

from test_python_verifier import LOAD_ERRORS, NO_CRYPTOGRAPHY, RESULT, run_verifier


@unittest.skipIf(NO_CRYPTOGRAPHY, NO_CRYPTOGRAPHY)
class LoadErrorWalkTest(unittest.TestCase):
    def test_every_file_at_any_depth_is_refused(self) -> None:
        paths = sorted(LOAD_ERRORS.rglob("*.json"))
        self.assertGreater(len(paths), 0, "no *.json file under fixtures/load-errors/")
        for path in paths:
            with self.subTest(path.relative_to(LOAD_ERRORS).as_posix()):
                run = run_verifier(path)
                output = run.stdout + run.stderr
                self.assertEqual(run.returncode, 1, output)
                self.assertEqual(RESULT.findall(run.stdout), [("FAIL", str(path))], output)


if __name__ == "__main__":
    unittest.main()
