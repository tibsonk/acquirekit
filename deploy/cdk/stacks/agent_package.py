"""Build the AgentCore Runtime direct code deployment package (a .zip) with pure Python.

No Docker, no Finch, no extra tools: the dependencies come from pip (Linux arm64 wheels
only, ``--only-binary``), the agent code is copied from the repository, and the archive is
written with ``zipfile``. The same inputs always give the same bytes, so CDK uploads the file
only when something changed.

Shape (from the AgentCore Runtime docs, "Direct code deployment for Python"):

* the Runtime runs the zip on Amazon Linux 2023, arm64 by default, ``PYTHON_3_13``;
* the entry point is a ``.py`` file at the zip root (``main.py``);
* files are 644 (executables and directories 755), no ``__pycache__``;
* the limit is 250 MB zipped and 750 MB unzipped.

Run it by hand with ``python deploy/cdk/stacks/agent_package.py [output.zip]``.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
REQUIREMENTS = REPO_ROOT / "acquirekit" / "agent" / "runtime" / "requirements.txt"
CACHE_DIR = REPO_ROOT / "deploy" / "cdk" / ".agent-package"
# Set to a ready zip to skip the build (used by tests and offline synth).
ZIP_ENV = "ACQUIREKIT_AGENT_ZIP"

RUNTIME_ID = "PYTHON_3_13"  # AWS::BedrockAgentCore::Runtime CodeConfiguration.Runtime
PIP_PYTHON = "3.13"
# Amazon Linux 2023 has glibc 2.34, so every manylinux tag up to 2_34 is usable.
PIP_PLATFORMS = ("manylinux2014_aarch64", "manylinux_2_28_aarch64", "manylinux_2_34_aarch64")
ENTRY_POINT = ("opentelemetry-instrument", "main.py")  # ADOT tracing, as the docs show

MAX_ZIP_BYTES = 250 * 1024 * 1024
MAX_UNZIPPED_BYTES = 750 * 1024 * 1024

# What the agent imports. The tools run in Lambda, not here. Keep in step with the
# Dockerfile and IMAGE_CONTEXT (a test compares them).
AGENT_FILES = (
    "acquirekit/__init__.py",
    "acquirekit/agent/__init__.py",
    "acquirekit/agent/errors.py",
    "acquirekit/agent/logging_config.py",
    "acquirekit/agent/verbs.py",
    "acquirekit/agent/bedrock_config.py",
    "acquirekit/agent/prompts/system_prompt.txt",
    "acquirekit/agent/runtime/__init__.py",
    "acquirekit/agent/runtime/settings.py",
    "acquirekit/agent/runtime/agent.py",
    "acquirekit/agent/runtime/app.py",
)
MAIN_PY = '''"""AgentCore Runtime direct code deployment entry point."""

import logging

from acquirekit.agent.runtime.app import app

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    app.run()
'''

_FIXED_TIME = (2020, 1, 1, 0, 0, 0)  # zip timestamps cannot be earlier than 1980


class PackageTooLargeError(RuntimeError):
    """The package is over the AgentCore Runtime direct code deployment limit."""


def pip_command(target: Path) -> list[str]:
    """The pip call that installs the pinned set as Linux arm64 wheels into ``target``."""
    cmd = [
        sys.executable, "-m", "pip", "install", "--quiet", "--no-deps", "--no-compile",
        "--disable-pip-version-check", "--target", str(target),
        "--implementation", "cp", "--python-version", PIP_PYTHON, "--only-binary=:all:",
        "-r", str(REQUIREMENTS),
    ]  # fmt: skip
    for platform in PIP_PLATFORMS:
        cmd += ["--platform", platform]
    return cmd


def input_hash() -> str:
    """A short hash of everything that goes into the zip, for the cache file name."""
    digest = hashlib.sha256()
    digest.update(REQUIREMENTS.read_bytes())
    digest.update(MAIN_PY.encode())
    digest.update(" ".join((RUNTIME_ID, PIP_PYTHON, *PIP_PLATFORMS, *ENTRY_POINT)).encode())
    for name in AGENT_FILES:
        digest.update(name.encode())
        digest.update((REPO_ROOT / name).read_bytes())
    return digest.hexdigest()[:16]


def _relocate_scripts(bin_dir: Path) -> None:
    """Point console scripts at ``python3`` on the PATH, not at the interpreter that ran pip."""
    for script in bin_dir.glob("*") if bin_dir.is_dir() else ():
        data = script.read_bytes()
        if data.startswith(b"#!") and b"python" in data.split(b"\n", 1)[0]:
            script.write_bytes(b"#!/usr/bin/env python3\n" + data.split(b"\n", 1)[1])


def stage(target: Path) -> None:
    """Install the dependencies and copy the agent code into ``target``."""
    subprocess.run(pip_command(target), check=True)  # noqa: S603 - fixed argument list
    for cache in target.rglob("__pycache__"):
        shutil.rmtree(cache)
    _relocate_scripts(target / "bin")
    for name in AGENT_FILES:
        dest = target / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / name, dest)
    (target / "main.py").write_text(MAIN_PY)


def write_zip(source: Path, dest: Path) -> int:
    """Write ``source`` as a reproducible zip. Returns the unzipped size in bytes."""
    unzipped = 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(p for p in source.rglob("*") if p.is_file()):
            executable = bool(path.stat().st_mode & stat.S_IXUSR)
            info = zipfile.ZipInfo(path.relative_to(source).as_posix(), _FIXED_TIME)
            info.create_system = 3  # Unix: the mode below is honoured
            info.external_attr = (0o755 if executable else 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            data = path.read_bytes()
            unzipped += len(data)
            archive.writestr(info, data, compresslevel=9)
    return unzipped


def check_size(zip_path: Path, unzipped_bytes: int | None = None) -> None:
    """Raise ``PackageTooLargeError`` when the package is over either limit."""
    zipped = zip_path.stat().st_size
    if zipped > MAX_ZIP_BYTES:
        raise PackageTooLargeError(
            f"{zip_path.name} is {zipped / 2**20:.0f} MB; the limit is "
            f"{MAX_ZIP_BYTES // 2**20} MB. Use -c agentRuntimeMode=container."
        )
    if unzipped_bytes is not None and unzipped_bytes > MAX_UNZIPPED_BYTES:
        raise PackageTooLargeError(
            f"{zip_path.name} unzips to {unzipped_bytes / 2**20:.0f} MB; the limit is "
            f"{MAX_UNZIPPED_BYTES // 2**20} MB. Use -c agentRuntimeMode=container."
        )


def build(output: Path | None = None) -> Path:
    """Return the path of the agent zip, building it when it is not cached yet.

    ``ACQUIREKIT_AGENT_ZIP`` names a ready zip and skips the build.
    """
    ready = os.environ.get(ZIP_ENV)
    if ready:
        return Path(ready)
    dest = output or CACHE_DIR / f"agent-{input_hash()}.zip"
    if dest.exists():
        return dest
    with tempfile.TemporaryDirectory(prefix="acquirekit-agent-") as tmp:
        staged = Path(tmp) / "package"
        staged.mkdir()
        stage(staged)
        partial = dest.with_suffix(".partial")
        unzipped = write_zip(staged, partial)
    try:
        check_size(partial, unzipped)
    except PackageTooLargeError:
        partial.unlink()
        raise
    partial.replace(dest)
    return dest


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    path = build(Path(args[0]) if args else None)
    sys.stdout.write(f"{path} ({path.stat().st_size / 2**20:.1f} MB)\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
