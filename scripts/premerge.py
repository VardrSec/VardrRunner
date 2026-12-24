"""Run VardrRunner's local development checks on Windows or Ubuntu."""

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    checks = (
        (".github/scripts/test_ci_changes.py",),
        ("-m", "ruff", "check", "vardrrunner", "tests", "container"),
        ("-m", "ruff", "format", "--check", "vardrrunner", "tests", "container"),
        ("-m", "mypy", "--platform", "linux", "vardrrunner"),
        ("-m", "bandit", "-r", "vardrrunner", "-ll", "-q"),
        (
            "-m", "pytest", "-ra",
            "tests/test_config.py",
            "tests/test_platform_readiness.py",
            "tests/test_redaction.py",
            "tests/test_release_sbom_policy.py",
            "tests/test_windows_export.py",
        ),
    )
    for args in checks:
        print(f"+ python {' '.join(args)}", flush=True)
        result = subprocess.run([sys.executable, *args], cwd=ROOT, check=False)
        if result.returncode:
            return result.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
