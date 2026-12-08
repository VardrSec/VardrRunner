"""Select work from the complete event diff; uncertain changes run every check."""

import json
import os
import re
import subprocess
from pathlib import Path


def classify(paths):
    if not paths:
        return {"ci": True, "container": True, "metadata": True}
    selected = {"ci": False, "container": False, "metadata": False}
    for path in paths:
        # Contract JSON under docs/ is executable input, not prose. README.md is
        # copied into the package/image, and container/** includes source evidence.
        if path in {"CHANGELOG.md", "SECURITY.md"} or (
            path.startswith("docs/") and path.endswith(".md")
        ):
            continue
        if path in {"README.md", ".github/workflows/release.yml"}:
            selected["metadata"] = True
            continue
        if path in {".github/dependabot.yml", ".gitleaksignore", ".github/workflows/secrets.yml",
                    ".github/workflows/tool-pins.yml", ".gitignore"}:
            continue
        selected["ci"] = True
        if path == ".github/workflows/ci.yml":
            selected["metadata"] = True
            continue
        if path.startswith("tests/test_") and path.endswith(".py") and path != (
            "tests/test_egress_packets.py"
        ):
            continue
        # Unknown paths deliberately select the container too. Its real inputs
        # include runtime code, Dockerfiles, manifests, source patches, and the
        # tests/container_* helpers and egress fixture invoked by the workflow.
        selected["container"] = selected["metadata"] = True
    return selected


def changed_paths(event_name, event):
    if event_name == "pull_request":
        base = event["pull_request"]["base"]["sha"]
        head = event["pull_request"]["head"]["sha"]
        separator = "..."
    elif event_name == "push":
        base, head = event["before"], event["after"]
        separator = ".."
    else:
        raise ValueError("manual or unrecognized event requires complete checks")
    for revision in (base, head):
        if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("missing or invalid comparison revision")
        if revision == "0" * 40:
            raise ValueError("new or deleted branch requires complete checks")
    result = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", f"{base}{separator}{head}"],
        check=True,
        capture_output=True,
    )
    return [path.decode("utf-8", errors="surrogateescape") for path in result.stdout.split(b"\0") if path]


def select(event_name, event):
    try:
        return classify(changed_paths(event_name, event))
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"::notice::Running complete checks: {error}")
        return {"ci": True, "container": True, "metadata": True}


def main():
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
        selected = select(os.environ.get("GITHUB_EVENT_NAME"), event)
    except (KeyError, OSError, ValueError):
        print("::notice::Event data unavailable; running complete checks")
        selected = {"ci": True, "container": True, "metadata": True}
    output = "".join(f"{name}={str(value).lower()}\n" for name, value in selected.items())
    print(output, end="")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        stream.write(output)


if __name__ == "__main__":
    main()
