#!/usr/bin/env python3
"""Tests for scripts/docs_check.py.

GoRunRefCheckTest holds the regression tests for the go run ref check. Each
builds a throwaway git repository in a temporary directory (one commit and
one lightweight tag, written with plumbing commands), writes a README.md
fixture text into it and runs the check against that repository. Every git
command, the check's own included, reads no user or system git
configuration. The tracked files are never read or modified, so the tests
hold in a shallow checkout.

RealTreeTest runs the script's main check on this repository, so a stale
fixture count, layout entry or go run ref in the docs fails the unit tests,
and with them every run of `python3 -m unittest discover -s tests`. The
README's first command names a commit of main, so the test fails in a clone
that does not hold that commit, such as a depth-1 checkout; the failure says
to fetch the history. It also reads the layout block's lines for
scripts/docs_check.py and tests/, which must name the go run ref check and
the file its tests are in. It reads the tracked files and modifies none.

Usage:
    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import docs_check  # noqa: E402

MODULE = "github.com/opena2a-standards/aip-conformance"
TAG = "v1.2.3"
IDENTITY = "docs check test"
EMAIL = "docs-check@example.invalid"
DATE = "2026-01-01T00:00:00Z"
GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": IDENTITY,
    "GIT_AUTHOR_EMAIL": EMAIL,
    "GIT_AUTHOR_DATE": DATE,
    "GIT_COMMITTER_NAME": IDENTITY,
    "GIT_COMMITTER_EMAIL": EMAIL,
    "GIT_COMMITTER_DATE": DATE,
}
# Set when git runs a hook; each would point the commands at another repository.
REPOSITORY_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
)


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, input="", check=True, capture_output=True, text=True
    ).stdout.strip()


def command(ref: str, path: str = "/verifiers/go") -> str:
    return f"go run {MODULE}{path}@{ref}"


class GoRunRefCheckTest(unittest.TestCase):
    def setUp(self) -> None:
        env = mock.patch.dict(os.environ, GIT_ENV)
        env.start()
        self.addCleanup(env.stop)
        for name in REPOSITORY_ENV:
            os.environ.pop(name, None)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        self.root.mkdir()
        git(self.root, "init", "-q", "--object-format=sha1", "--initial-branch=main")
        self.tree = git(self.root, "mktree")
        self.commit = git(self.root, "commit-tree", "--no-gpg-sign", "-m", "first", self.tree)
        git(self.root, "update-ref", "refs/heads/main", self.commit)
        git(self.root, "update-ref", f"refs/tags/{TAG}", self.commit)

    def check(self, root: Path, readme: str, docs: dict[str, str] | None = None) -> list[str]:
        (root / "README.md").write_text(readme, encoding="utf-8")
        for name, text in (docs or {}).items():
            (root / "docs").mkdir(exist_ok=True)
            (root / "docs" / name).write_text(text, encoding="utf-8")
        return docs_check.check_go_run_refs(root)

    def test_tag_the_repository_lacks_fails(self) -> None:
        problems = self.check(self.root, f"Run it:\n\n```bash\n{command('v9.9.9')}\n```\n")
        self.assertEqual(len(problems), 1, problems)
        self.assertTrue(problems[0].startswith("README.md:4: "), problems)
        self.assertIn(f"`{command('v9.9.9')}`", problems[0])
        self.assertNotIn("shallow", problems[0])

    def test_full_commit_in_the_repository_passes(self) -> None:
        self.assertEqual(len(self.commit), 40)
        self.assertEqual(self.check(self.root, f"```bash\n{command(self.commit)}\n```\n"), [])

    def test_tag_in_the_repository_passes(self) -> None:
        text = f"`{command(TAG)}` runs the suite, as does {command(TAG)}.\n"
        self.assertEqual(self.check(self.root, text), [])

    def test_latest_passes_where_it_resolves(self) -> None:
        for path in ("/scripts/generate-fixtures", "/cmd/aip-verify"):
            with self.subTest(path=path):
                self.assertEqual(self.check(self.root, command("latest", path) + "\n"), [])

    def test_latest_on_the_verifier_path_fails(self) -> None:
        text = f"Run it:\n\n```bash\n{command('latest')}\n```\n\nOr run {command('latest')}.\n"
        problems = self.check(self.root, text)
        self.assertEqual([p.split(": ")[0] for p in problems], ["README.md:4", "README.md:7"])
        for problem in problems:
            self.assertIn(f"`{command('latest')}`", problem)
            self.assertIn("does not reach the root module", problem)
            self.assertNotIn("neither `latest`", problem)

    def test_full_hex_that_names_no_commit_fails(self) -> None:
        missing = "0123456789abcdef" * 2 + "01234567"
        self.assertEqual(len(self.tree), 40)
        problems = self.check(self.root, f"{command(self.tree)}\n{command(missing)}\n")
        self.assertEqual([p.split(": ")[0] for p in problems], ["README.md:1", "README.md:2"])

    def test_abbreviated_commit_and_branch_fail(self) -> None:
        problems = self.check(self.root, f"{command(self.commit[:12])}\n{command('main')}\n")
        self.assertEqual([p.split(": ")[0] for p in problems], ["README.md:1", "README.md:2"])

    def test_every_command_form_on_this_module_is_read(self) -> None:
        text = (
            f"go run -mod=mod {MODULE}/verifiers/go@v9.9.9\n"
            f"go run {MODULE}@v9.9.9\n"
            f"go run \\\n  {MODULE}/verifiers/go@v9.9.9 ./fixtures\n"
        )
        problems = self.check(self.root, text)
        self.assertEqual(
            [p.split(": ")[0] for p in problems], ["README.md:1", "README.md:2", "README.md:3"]
        )

    def test_docs_pages_are_read_with_their_line(self) -> None:
        problems = self.check(
            self.root, command(TAG) + "\n", {"guide.md": f"# Guide\n\n`{command('v9.9.9')}`\n"}
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertTrue(problems[0].startswith("docs/guide.md:3: "), problems)

    def test_other_modules_are_not_read(self) -> None:
        text = (
            "go run github.com/opena2a-standards/atx-conformance/cmd/atx-verify@v9.9.9\n"
            f"go run {MODULE}-extra/verifiers/go@v9.9.9\n"
        )
        self.assertEqual(self.check(self.root, text), [])

    def test_ref_outside_a_shallow_clone_fails_and_says_the_clone_is_shallow(self) -> None:
        second = git(
            self.root, "commit-tree", "--no-gpg-sign", "-p", self.commit, "-m", "second", self.tree
        )
        git(self.root, "update-ref", "refs/heads/main", second)
        clone = self.root.parent / "clone"
        git(self.root.parent, "clone", "-q", "--depth", "1", self.root.as_uri(), str(clone))
        self.assertEqual(git(clone, "rev-parse", "--is-shallow-repository"), "true")

        problems = self.check(clone, f"{command(self.commit)}\n{command(TAG)}\n{command(second)}\n")
        self.assertEqual([p.split(": ")[0] for p in problems], ["README.md:1", "README.md:2"])
        for problem in problems:
            self.assertIn("shallow", problem)

        # Fetching history does not make latest resolve, so the hint is left off.
        problems = self.check(clone, command("latest") + "\n")
        self.assertEqual(len(problems), 1, problems)
        self.assertNotIn("shallow", problems[0])


class RealTreeTest(unittest.TestCase):
    """Run docs_check.main() on the repository this file is in."""

    def setUp(self) -> None:
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for name in REPOSITORY_ENV:
            os.environ.pop(name, None)

    def run_main(self) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = docs_check.main()
        return code, out.getvalue()

    def test_docs_of_this_repository_are_current(self) -> None:
        # Nothing is left out: the fixture counts, the layout block and the
        # ref of every go run command are checked against this clone. The
        # README's first command names a commit of main by its full id, so
        # this fails, with the script's own report, in a clone without that
        # commit.
        code, output = self.run_main()
        self.assertEqual(code, 0, output)
        self.assertIn("go run refs are current", output)

    def test_readme_first_command_names_a_commit_this_clone_has(self) -> None:
        # The command must name a full commit id: the module has no tag, so
        # a tag is an unknown revision, and latest does not reach the root
        # module on this path.
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        match = docs_check.GO_RUN.search(text)
        self.assertIsNotNone(match, "README.md holds no go run command on this module")
        self.assertEqual(match["target"], docs_check.NO_LATEST_TARGET)
        ref = match["ref"]
        self.assertRegex(ref, r"\A[0-9a-f]{40}\Z")
        found = docs_check.git(REPO_ROOT, "cat-file", "-e", f"{ref}^{{commit}}")
        self.assertEqual(
            found.returncode,
            0,
            f"commit {ref} is not in this clone; in a shallow clone, run `git fetch --unshallow`",
        )

    def test_main_reports_a_stale_count_with_exit_1(self) -> None:
        # Guards the test above against a main() that passes whatever the
        # docs say: with one fixture more than the tree has, every count in
        # the docs is stale.
        fixtures = len(list((REPO_ROOT / "fixtures").glob("*.json")))
        self.assertGreater(fixtures, 0)
        real = docs_check.check_counts
        with (
            mock.patch.object(docs_check, "check_go_run_refs", return_value=[]),
            mock.patch.object(docs_check, "check_counts", lambda count: real(count + 1)),
        ):
            code, output = self.run_main()
        self.assertEqual(code, 1, output)
        self.assertIn(f"does not match the {fixtures + 1} fixtures in fixtures/", output)
        self.assertIn("README.md:", output)

    def test_layout_block_names_the_go_run_ref_check_and_its_tests(self) -> None:
        # check_layout() reads only the path that opens each line, so the
        # description after it can fall behind the script. These two lines
        # must say that docs_check.py checks go run refs and where the tests
        # of that check are.
        text = docs_check.LAYOUT_DOC.read_text(encoding="utf-8")
        block = docs_check.LAYOUT_BLOCK.search(text)
        self.assertIsNotNone(block)
        described = {}
        for line in block[1].splitlines():
            entry, _, description = line.partition(" ")
            described[entry] = description.strip()
        self.assertIn("`go run`", described["scripts/docs_check.py"])
        self.assertIn("ref", described["scripts/docs_check.py"])
        self.assertIn("test_docs_check.py", described["tests/"])
        self.assertIn("`go run` ref check", described["tests/"])
        self.assertTrue((REPO_ROOT / "tests" / "test_docs_check.py").is_file())


if __name__ == "__main__":
    unittest.main()
