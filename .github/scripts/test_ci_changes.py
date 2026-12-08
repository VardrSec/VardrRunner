"""Regression scenarios for skipping only work unrelated to changed inputs."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci_changes import changed_paths, classify, select


class SelectionTests(unittest.TestCase):
    def test_prose_only(self):
        self.assertEqual(
            classify(["CHANGELOG.md", "SECURITY.md", "docs/container.md"]),
            {"ci": False, "container": False, "metadata": False},
        )

    def test_runtime_and_build_inputs_keep_every_check(self):
        for path in (
            "vardrrunner/api.py", "vardrrunner/tool_manifest.json", "Dockerfile",
            "Dockerfile.worker", ".dockerignore", "LICENSE", "pyproject.toml",
            "container/glibc/build.sh", "container/acl/README.md", "tests/container_gau.py",
            "tests/test_egress_packets.py", "docs/contracts/contract-v1.schema.json",
            ".github/workflows/container.yml", ".github/scripts/ci_changes.py", "new-component/file",
        ):
            with self.subTest(path=path):
                self.assertEqual(classify([path]), {"ci": True, "container": True, "metadata": True})

    def test_policy_and_packaging_union(self):
        policy = [".gitleaksignore", ".github/workflows/secrets.yml", ".github/dependabot.yml",
                  ".github/workflows/tool-pins.yml", ".gitignore"]
        self.assertFalse(any(classify(policy).values()))
        for path in ("README.md", ".github/workflows/release.yml"):
            self.assertEqual(classify([path] + policy), {"ci": False, "container": False, "metadata": True})
            self.assertTrue(all(classify([path, "vardrrunner/api.py"] + policy).values()))
        self.assertTrue(all(classify([]).values()))

    def test_unit_only_change_keeps_full_ci_without_container_build(self):
        self.assertEqual(classify(["tests/test_config.py"]), {"ci": True, "container": False, "metadata": False})

    def test_mixed_docs_and_code(self):
        self.assertEqual(
            classify(["docs/cli.md", "vardrrunner/cli.py"]), {"ci": True, "container": True, "metadata": True}
        )

    def test_unknown_manual_and_bad_event_run_everything(self):
        for name, event in (("workflow_dispatch", {}), ("pull_request", {}), ("push", {})):
            with self.subTest(name=name):
                self.assertEqual(select(name, event), {"ci": True, "container": True, "metadata": True})

    def test_failed_diff_runs_everything(self):
        event = {"before": "a" * 40, "after": "b" * 40}
        with patch("ci_changes.subprocess.run", side_effect=subprocess.CalledProcessError(1, "git")):
            self.assertEqual(select("push", event), {"ci": True, "container": True, "metadata": True})

    def test_first_push_runs_everything(self):
        self.assertEqual(
            select("push", {"before": "0" * 40, "after": "b" * 40}),
            {"ci": True, "container": True, "metadata": True},
        )


class GitDiffTests(unittest.TestCase):
    def setUp(self):
        self.original_directory = Path.cwd()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        os.chdir(self.directory.name)
        self.addCleanup(os.chdir, self.original_directory)
        self.git("init", "-q")
        self.git("config", "user.name", "CI fixture")
        self.git("config", "user.email", "ci-fixture@example.invalid")
        self.write("vardrrunner/example.py", "initial\n")
        self.write("docs/guide.md", "initial\n")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL).decode().strip()

    def write(self, path, content):
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def commit(self):
        self.git("add", "--all")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def test_push_checks_all_commits_not_only_last_prose_commit(self):
        self.write("vardrrunner/example.py", "changed\n")
        self.commit()
        self.write("docs/guide.md", "changed\n")
        head = self.commit()
        paths = changed_paths("push", {"before": self.base, "after": head})
        self.assertEqual(set(paths), {"vardrrunner/example.py", "docs/guide.md"})
        self.assertEqual(classify(paths), {"ci": True, "container": True, "metadata": True})

    def test_rename_into_docs_still_checks_deleted_code(self):
        self.git("mv", "vardrrunner/example.py", "docs/example.md")
        head = self.commit()
        paths = changed_paths("pull_request", {"pull_request": {
            "base": {"sha": self.base}, "head": {"sha": head},
        }})
        self.assertIn("vardrrunner/example.py", paths)
        self.assertIn("docs/example.md", paths)
        self.assertEqual(classify(paths), {"ci": True, "container": True, "metadata": True})

    def test_deleted_input_and_unusual_filename_are_retained(self):
        Path("vardrrunner/example.py").unlink()
        unusual = "unknown\nname.py" if os.name == "posix" else "unknown name.py"
        self.write(unusual, "changed\n")
        head = self.commit()
        paths = changed_paths("push", {"before": self.base, "after": head})
        self.assertEqual(set(paths), {"vardrrunner/example.py", unusual})
        self.assertEqual(classify(paths), {"ci": True, "container": True, "metadata": True})

    def test_pr_uses_merge_base_instead_of_including_base_only_changes(self):
        self.git("checkout", "-qb", "prose-change")
        self.write("docs/guide.md", "prose change\n")
        head = self.commit()
        self.git("checkout", "-qb", "base-change", self.base)
        self.write("vardrrunner/example.py", "base-only runtime change\n")
        base = self.commit()
        paths = changed_paths("pull_request", {"pull_request": {
            "base": {"sha": base}, "head": {"sha": head},
        }})
        self.assertEqual(paths, ["docs/guide.md"])
        self.assertEqual(classify(paths), {"ci": False, "container": False, "metadata": False})


if __name__ == "__main__":
    unittest.main()
