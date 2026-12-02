"""Private-denylist and binary-file checks for the public repository."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Collection, Iterable

import pytest


# Binary package assets must be individually reviewed before being added here.
BINARY_ALLOWLIST: frozenset[str] = frozenset()


def _tracked_files(root: Path) -> list[Path]:
    output = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
    ).stdout
    return [Path(os.fsdecode(raw_path)) for raw_path in output.split(b"\0") if raw_path]


def _scan_files(
    root: Path,
    relative_paths: Iterable[Path],
    terms: Collection[str],
    binary_allowlist: Collection[str] = BINARY_ALLOWLIST,
) -> tuple[list[str], list[str]]:
    """Return denylist match locations and non-allow-listed binary paths."""
    folded_terms = tuple(term.casefold() for term in terms if term)
    denylist_matches: set[str] = set()
    unexpected_binaries: list[str] = []

    for relative in relative_paths:
        relative_name = relative.as_posix()
        path = root / relative
        if not path.is_file():
            continue

        folded_name = relative_name.casefold()
        if any(term in folded_name for term in folded_terms):
            denylist_matches.add(f"{relative_name}: file name")

        data = path.read_bytes()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = None

        if text is None or "\0" in text:
            if relative_name not in binary_allowlist:
                unexpected_binaries.append(relative_name)
            continue

        folded_text = text.casefold()
        if any(term in folded_text for term in folded_terms):
            denylist_matches.add(f"{relative_name}: contents")

    return sorted(denylist_matches), sorted(unexpected_binaries)


def test_tracked_files_are_utf8_text_or_reviewed_binary_assets():
    root = Path(__file__).resolve().parents[1]
    _, unexpected_binaries = _scan_files(root, _tracked_files(root), ())

    assert not unexpected_binaries, (
        "tracked binary files require explicit review and allow-listing:\n"
        + "\n".join(unexpected_binaries)
    )


def test_tracked_file_names_and_text_contain_no_private_denylist_terms():
    denylist_file = os.environ.get("PII_DENYLIST_FILE")
    if not denylist_file:
        pytest.skip("PII_DENYLIST_FILE is not set")

    root = Path(__file__).resolve().parents[1]
    terms = [
        line.strip()
        for line in Path(denylist_file).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    matches, unexpected_binaries = _scan_files(root, _tracked_files(root), terms)

    assert not unexpected_binaries, (
        "tracked binary files require explicit review and allow-listing:\n"
        + "\n".join(unexpected_binaries)
    )
    assert not matches, "private denylist matches:\n" + "\n".join(matches)


def test_scanner_uses_unicode_casefold_for_names_and_contents(tmp_path: Path):
    named = Path("ŽĄSIS.txt")
    content = Path("content.txt")
    (tmp_path / named).write_text("safe", encoding="utf-8")
    (tmp_path / content).write_text("STRAẞE", encoding="utf-8")

    matches, unexpected_binaries = _scan_files(
        tmp_path,
        [named, content],
        ["žąsis", "strasse"],
    )

    assert matches == ["content.txt: contents", "ŽĄSIS.txt: file name"]
    assert unexpected_binaries == []


def test_scanner_rejects_binary_files_unless_explicitly_allowlisted(tmp_path: Path):
    binary = Path("asset.bin")
    (tmp_path / binary).write_bytes(b"\x89PNG\r\n\x1a\n")

    _, unexpected_binaries = _scan_files(tmp_path, [binary], ())
    assert unexpected_binaries == ["asset.bin"]

    _, allowlisted_binaries = _scan_files(
        tmp_path,
        [binary],
        (),
        binary_allowlist={"asset.bin"},
    )
    assert allowlisted_binaries == []
