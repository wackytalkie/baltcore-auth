"""Optional private-denylist scan for the public repository."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest


def test_tracked_text_files_contain_no_private_denylist_terms():
    denylist_file = os.environ.get("PII_DENYLIST_FILE")
    if not denylist_file:
        pytest.skip("PII_DENYLIST_FILE is not set")

    root = Path(__file__).resolve().parents[1]
    terms = [line.strip().casefold() for line in Path(denylist_file).read_text(encoding="utf-8").splitlines()
             if line.strip()]
    tracked = subprocess.run(
        ["git", "ls-files", "-z"], cwd=root, check=True, capture_output=True,
    ).stdout.split(b"\0")
    matches: list[str] = []
    for raw_path in tracked:
        if not raw_path:
            continue
        relative = Path(os.fsdecode(raw_path))
        path = root / relative
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        try:
            text = data.decode("utf-8").casefold()
        except UnicodeDecodeError:
            continue
        for term in terms:
            if term in text:
                matches.append(f"{relative}: {term!r}")

    assert not matches, "private denylist matches:\n" + "\n".join(matches)
