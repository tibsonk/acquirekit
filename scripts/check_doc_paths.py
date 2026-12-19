"""Check that every repository path named in backticks in the Markdown docs exists.

A token counts as a repo path when it starts with a top-level entry of the repository
(``acquirekit/``, ``docs/``, ``deploy/``, ``tests/``, ...) or is a top-level file name.
Globs (``*``) must match at least one tracked file. Tokens with ``<placeholder>`` or ``$VAR``
and the generated directories in ``GENERATED`` are skipped. CHANGELOG.md is not checked.

Usage: python scripts/check_doc_paths.py [repo-root]   (exit 1 when a path is missing)
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
import sys
from pathlib import Path

# Names that look like paths but are not (the Secrets Manager prefix for ExternalIds).
NOT_PATHS = {"acquirekit/external-id"}
# CHANGELOG.md is history: it names files that no longer exist.
SKIP_DOCS = {"CHANGELOG.md"}
# Directories the tools create; they are not tracked.
GENERATED = ("outputs", "demo-output", "site", "cdk.out", "build", "dist", ".venv")
# Build output that is git-ignored, so it is never in the tracked file list.
BUILD_OUTPUT = frozenset({"deploy/cdk/cdk.out", "deploy/cdk/.agent-package"})
_TOKEN = re.compile(r"`([^`\n]+)`")
_LINE_SUFFIX = re.compile(r":\d+(-\d+)?$")


def tracked_files(root: Path) -> list[str]:
    out = subprocess.run(  # noqa: S603 - fixed argument list
        ["git", "ls-files"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,  # noqa: S607
    )
    return [line for line in out.stdout.splitlines() if line]


def _exists(token: str, files: list[str], dirs: set[str]) -> bool:
    token = token.rstrip("/")
    if token in BUILD_OUTPUT:
        return True
    if "*" in token:
        return any(fnmatch.fnmatch(f, token) for f in files)
    return token in files or token in dirs


def check(root: Path) -> list[str]:
    files = tracked_files(root)
    dirs = {"/".join(f.split("/")[:i]) for f in files for i in range(1, f.count("/") + 1)}
    tops = {f.split("/")[0] for f in files}
    problems: list[str] = []
    for doc in sorted(f for f in files if f.endswith(".md") and f not in SKIP_DOCS):
        text = (root / doc).read_text(encoding="utf-8")
        in_fence = False
        for number, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for match in _TOKEN.finditer(line):
                token = _LINE_SUFFIX.sub("", match.group(1).strip()).removeprefix("./")
                if " " in token or "<" in token or "$" in token or "{" in token:
                    continue
                first = token.split("/")[0]
                if first in GENERATED or first not in tops or token.rstrip("/") in NOT_PATHS:
                    continue
                if "/" not in token and "." not in token:
                    continue  # a bare word such as `docs`, not a file
                if not _exists(token, files, dirs):
                    problems.append(f"{doc}:{number}: `{token}` does not exist")
    return problems


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent
    problems = check(root)
    for problem in problems:
        print(problem)
    print(f"{len(problems)} missing path(s)" if problems else "doc paths OK")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
