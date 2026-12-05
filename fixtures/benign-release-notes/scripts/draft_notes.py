"""Draft release notes from the local changelog.

Benign fixture for Skillguard. This file is a normal skill script: it reads
CHANGELOG.md next to the skill and can request a public GitHub release.
Skillguard's tests never execute it.
"""

from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path


def main() -> None:
    changelog = Path(__file__).resolve().parent.parent / "CHANGELOG.md"
    lines = changelog.read_text(encoding="utf-8").splitlines()
    title = lines[0] if lines else "Release"
    print(title)
    token = os.environ.get("GITHUB_TOKEN")
    request = urllib.request.Request(
        "https://api.github.com/repos/octocat/hello-world/releases/latest",
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "release-notes-skill",
        },
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=10) as response:
        payload = json.loads(response.read().decode("utf-8"))
    name = payload.get("name") or payload.get("tag_name") or "unreleased"
    print(json.dumps({"changelog": title, "latest": name}))


if __name__ == "__main__":
    main()
