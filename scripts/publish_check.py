"""Release check: fail on anything that should not be in a public release.

Checks (tracked files and commit authors only):

1. release placeholders (``<OWNER>``, ``<REPOSITORY_URL>``) still present
2. tracked build, cache, environment or key files (``cdk.out``, ``.venv``, ``*.pem`` ...)
3. 12-digit numbers that are not documented example account IDs
4. e-mail addresses other than a GitHub noreply address or an example domain
5. local home paths (``/Users/name``, ``/home/name``, ``C:\\Users``)
6. files over the size limit (default 1 MB)
7. commit author and committer e-mails other than a noreply address
8. AWS access key IDs
9. ``make check`` (skip with ``--skip-tests``; CI runs it as its own job)

Usage: python scripts/publish_check.py [--root DIR] [--skip-tests] [--max-bytes N]
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import subprocess  # nosec B404 - fixed commands
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Example account IDs used in docs, fixtures and tests. Add one here only if it is made up.
EXAMPLE_IDS = {
    "123456789012",
    "987654321098",
    "999988887777",
    "111122223333",
    "444455556666",
    "210987654321",
}
ID_RE = re.compile(r"(?<![0-9A-Za-z.])[0-9]{12}(?![0-9A-Za-z])")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
HOME_RE = re.compile(
    r"/Users/[A-Za-z0-9._-]+|/home/[a-z][A-Za-z0-9._-]*|[A-Za-z]:\\Users\\|/private/var/"
)
HOME_OK = {"/home/someone", "/home/user", "/home/runner", "/home/ubuntu", "/home/vscode"}
# URL forms that must be filled even in files the placeholder check exempts as prose.
URL_PLACEHOLDER_RE = re.compile(r"github\.com[/:]<OWNER>|@<OWNER>|clone <REPOSITORY_URL>")
AKIA_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
EMAIL_OK_DOMAINS = ("users.noreply.github.com", "example.com", "example.org", "example.net")
EMAIL_OK_EXACT = {"git@github.com"}
BAD_PATH_RE = re.compile(
    r"(^|/)(cdk\.out|\.venv|venv|node_modules|__pycache__|\.agent-package|demo-output|site|build|dist"
    r"|\.pytest_cache|\.mypy_cache|\.ruff_cache|tmp|private)(/|$)"
    r"|(^|/)\.DS_Store$|(^|/)\.env$|\.(pem|key|p12|pfx)$|(^|/)id_(rsa|ed25519)$"
)
# These files hold the patterns above on purpose.
SELF = {"scripts/publish_check.py", "tests/unit/test_publish_check.py"}
PLACEHOLDER_TOOLS = {
    "scripts/check_placeholders.py",
    "tests/unit/test_check_placeholders.py",
}
LOCKFILES = {"requirements-lock.txt"}


def _git(root: Path, *args: str) -> str:
    return subprocess.run(  # noqa: S603  # nosec B603 B607 - fixed command, no user input
        ["git", *args],  # noqa: S607
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def _placeholders(root: Path) -> list[str]:
    spec = importlib.util.spec_from_file_location(
        "check_placeholders", HERE / "check_placeholders.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return [f"placeholder left: {hit}" for hit in mod.find_placeholders(root)]


def scan(root: Path, max_bytes: int) -> list[str]:
    """Return one line per problem found in the tracked files and the commit authors."""
    problems = _placeholders(root)
    for name in _git(root, "ls-files").splitlines():
        if BAD_PATH_RE.search(name):
            problems.append(f"tracked file that should not be published: {name}")
        path = root / name
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > max_bytes:
            problems.append(f"file over {max_bytes} bytes: {name} ({size})")
        if name in SELF | PLACEHOLDER_TOOLS:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if name not in LOCKFILES:
            for found in sorted(set(ID_RE.findall(text)) - EXAMPLE_IDS):
                if len(set(found)) > 1:
                    problems.append(f"12-digit number not in the example list: {name}: {found}")
        for mail in sorted(set(EMAIL_RE.findall(text))):
            if mail not in EMAIL_OK_EXACT and not mail.endswith(EMAIL_OK_DOMAINS):
                problems.append(f"e-mail address: {name}: {mail}")
        for home in sorted(set(HOME_RE.findall(text)) - HOME_OK):
            problems.append(f"local home path: {name}: {home}")
        if URL_PLACEHOLDER_RE.search(text):
            problems.append(f"placeholder left in a URL: {name}")
        if AKIA_RE.search(text):
            problems.append(f"AWS access key ID: {name}")
    log = _git(root, "log", "--all", "--format=%ae%n%ce")
    for mail in sorted(set(log.split())):
        if not mail.endswith("@users.noreply.github.com"):
            problems.append(f"commit e-mail is not a noreply address: {mail}")
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--root", default=str(HERE.parent))
    parser.add_argument("--skip-tests", action="store_true", help="do not run make check")
    parser.add_argument("--max-bytes", type=int, default=1_000_000)
    args = parser.parse_args(argv[1:])
    root = Path(args.root)
    problems = scan(root, args.max_bytes)
    for line in problems:
        print(f"FAIL: {line}", file=sys.stderr)
    if not args.skip_tests:
        code = subprocess.run(["make", "check"], cwd=root, check=False).returncode  # noqa: S603,S607  # nosec B603 B607
        if code != 0:
            problems.append("make check failed")
            print("FAIL: make check failed", file=sys.stderr)
    if problems:
        print(f"publish-check: {len(problems)} problem(s). Fix them before you release.", file=sys.stderr)
        return 1
    print("publish-check: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
