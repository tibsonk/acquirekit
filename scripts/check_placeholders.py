"""Fail when a publish placeholder (<OWNER>, <REPOSITORY_URL>) is still in a tracked file.

Run by the release workflow on a version tag, and by ``make check-placeholders``.
Files that only talk about the placeholders are skipped.

Usage: python scripts/check_placeholders.py [ROOT]
"""

from __future__ import annotations

import subprocess  # nosec B404 - fixed git command
import sys
from pathlib import Path

PLACEHOLDERS = ("<OWNER>", "<REPOSITORY_URL>")
# These files explain the placeholders; they are not where a real value is needed.
EXEMPT = {
    ".github/workflows/release.yml",
    "CHANGELOG.md",
    "Makefile",
    "docs/DEPLOYMENT_AGENT_GUIDE.md",
    "docs/specs/documentation-and-packaging/design.md",
    "scripts/check_placeholders.py",
    "scripts/publish_check.py",
    "tests/unit/test_publish_check.py",
    "tests/unit/test_check_placeholders.py",
}


def find_placeholders(root: Path) -> list[str]:
    """Return ``path: placeholder`` for every tracked file that still holds one."""
    listing = subprocess.run(  # noqa: S603  # nosec B603 B607 - fixed command, no user input
        ["git", "ls-files"],  # noqa: S607
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    hits: list[str] = []
    for name in listing:
        if name in EXEMPT:
            continue
        try:
            text = (root / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        hits += [f"{name}: {p}" for p in PLACEHOLDERS if p in text]
    return hits


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent
    hits = find_placeholders(root)
    for hit in hits:
        print(f"placeholder left: {hit}", file=sys.stderr)
    if hits:
        print(
            f"error: {len(hits)} placeholder(s) left; replace them before you tag", file=sys.stderr
        )
        return 1
    print("ok: no publish placeholders left")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
