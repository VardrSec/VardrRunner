"""Isolated ffuf preflight, launched under controlled process-tree ownership."""

import sys

from vardrrunner.runner import _probe_reachable_local

if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(2)
    raise SystemExit(0 if _probe_reachable_local(sys.argv[1], float(sys.argv[2])) is None else 1)
