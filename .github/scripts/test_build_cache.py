"""Exercise optional cache publication limits without running Docker builds."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("export_build_cache.sh").resolve()


class CacheBudgetTests(unittest.TestCase):
    def run_export(self, scenario):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            commands = root / "bin"
            commands.mkdir()
            stat = commands / "stat"
            stat.write_text("#!/bin/sh\nif [ \"$SCENARIO\" = low-space ]; then echo '1 4096'; else echo '4194304 4096'; fi\n")
            stat.chmod(0o755)
            docker = commands / "docker"
            docker.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
root = Path(os.environ['RUNNER_TEMP'])
(root / 'docker-invoked').touch()
scenario = os.environ['SCENARIO']
if scenario == 'failed':
    raise SystemExit(1)
target = root / 'runner-build-cache-new'
target.mkdir()
if scenario != 'incomplete':
    (target / 'index.json').write_text('{}')
with (target / 'blob').open('wb') as stream:
    stream.truncate(4 * 1024**3 + 1 if scenario == 'oversized' else 1024)
""")
            docker.chmod(0o755)
            output = root / "output"
            result = subprocess.run(
                ["bash", str(SCRIPT)], capture_output=True, text=True, timeout=15,
                env={**os.environ, "PATH": str(commands) + os.pathsep + os.environ["PATH"],
                     "RUNNER_TEMP": str(root), "GITHUB_OUTPUT": str(output), "SCENARIO": scenario},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            ready = output.read_text().splitlines()[-1]
            return ready, (root / "runner-build-cache/index.json").exists(), (root / "docker-invoked").exists()

    def test_small_complete_cache_can_be_published(self):
        self.assertEqual(self.run_export("small"), ("ready=true", True, True))

    def test_oversized_cache_is_never_published(self):
        self.assertEqual(self.run_export("oversized"), ("ready=false", False, True))

    def test_missing_index_is_not_a_valid_cache(self):
        self.assertEqual(self.run_export("incomplete"), ("ready=false", False, True))

    def test_export_failure_does_not_fail_verified_build(self):
        self.assertEqual(self.run_export("failed"), ("ready=false", False, True))

    def test_low_disk_space_skips_export_before_starting_docker(self):
        self.assertEqual(self.run_export("low-space"), ("ready=false", False, False))


if __name__ == "__main__":
    unittest.main()
