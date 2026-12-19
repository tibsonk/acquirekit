"""The AgentCore Runtime direct code deployment package (pure Python build, no Docker).

``test_real_build_fits_the_limit`` runs pip against the network, so it is opt-in:
``ACQUIREKIT_TEST_BUILD_ZIP=1 pytest tests/unit/test_agent_package.py``. CI sets it.
"""

from __future__ import annotations

import os
import re
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
sys.path.insert(0, str(ROOT / "deploy" / "cdk"))

from stacks import agent_package as pkg  # noqa: E402


def test_limits_are_the_documented_ones() -> None:
    assert pkg.MAX_ZIP_BYTES == 250 * 1024 * 1024
    assert pkg.MAX_UNZIPPED_BYTES == 750 * 1024 * 1024


def test_a_zip_over_250_mb_fails(tmp_path: Path) -> None:
    big = tmp_path / "big.zip"
    with big.open("wb") as handle:
        handle.truncate(pkg.MAX_ZIP_BYTES + 1)  # sparse file: no disk used
    with pytest.raises(pkg.PackageTooLargeError, match="250 MB"):
        pkg.check_size(big)
    with big.open("r+b") as handle:
        handle.truncate(pkg.MAX_ZIP_BYTES)
    pkg.check_size(big)  # exactly at the limit is allowed


def test_an_unzipped_size_over_750_mb_fails(tmp_path: Path) -> None:
    small = tmp_path / "small.zip"
    small.write_bytes(b"x")
    with pytest.raises(pkg.PackageTooLargeError, match="750 MB"):
        pkg.check_size(small, pkg.MAX_UNZIPPED_BYTES + 1)


def test_pip_installs_only_linux_arm64_wheels(tmp_path: Path) -> None:
    cmd = pkg.pip_command(tmp_path)
    assert "--only-binary=:all:" in cmd
    assert "--no-deps" in cmd
    assert cmd[cmd.index("--python-version") + 1] == "3.13"
    platforms = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--platform"]
    assert platforms and all(p.endswith("_aarch64") and "manylinux" in p for p in platforms)
    assert pkg.RUNTIME_ID == "PYTHON_3_13"


def test_agent_files_match_the_dockerfile() -> None:
    """The zip and the image hold the same code."""
    text = (ROOT / "acquirekit/agent/runtime/Dockerfile").read_text()
    copied: set[str] = set()
    for line in re.findall(r"^COPY (.+)$", text, flags=re.MULTILINE):
        *sources, dest = line.split()
        if dest.startswith("/tmp"):
            continue
        if dest.endswith("/"):
            copied |= {f"{dest}{Path(s).name}" for s in sources}
        else:
            copied |= set(sources)
    assert set(pkg.AGENT_FILES) == copied
    for name in pkg.AGENT_FILES:
        assert (ROOT / name).is_file(), name


def test_zip_is_reproducible_and_has_safe_modes(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "bin").mkdir(parents=True)
    (src / "main.py").write_text("x = 1\n")
    script = src / "bin" / "tool"
    script.write_text("#!/usr/bin/env python3\n")
    script.chmod(0o700)
    (src / "main.py").chmod(0o600)
    first, second = tmp_path / "a.zip", tmp_path / "b.zip"
    pkg.write_zip(src, first)
    os.utime(src / "main.py", (1, 1))
    pkg.write_zip(src, second)
    assert first.read_bytes() == second.read_bytes()
    with zipfile.ZipFile(first) as archive:
        modes = {i.filename: i.external_attr >> 16 for i in archive.infolist()}
    assert modes == {"bin/tool": 0o755, "main.py": 0o644}


def test_console_scripts_do_not_point_at_the_build_machine(tmp_path: Path) -> None:
    (tmp_path / "tool").write_bytes(b"#!/home/someone/.venv/bin/python\nprint(1)\n")
    (tmp_path / "plain").write_bytes(b"\x7fELF")
    pkg._relocate_scripts(tmp_path)
    assert (tmp_path / "tool").read_bytes() == b"#!/usr/bin/env python3\nprint(1)\n"
    assert (tmp_path / "plain").read_bytes() == b"\x7fELF"


def test_ready_zip_skips_the_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ready = tmp_path / "ready.zip"
    monkeypatch.setenv(pkg.ZIP_ENV, str(ready))
    assert pkg.build() == ready


@pytest.mark.skipif(
    os.environ.get("ACQUIREKIT_TEST_BUILD_ZIP") != "1", reason="needs network; opt-in"
)
def test_real_build_fits_the_limit(tmp_path: Path) -> None:
    path = pkg.build(tmp_path / "agent.zip")
    assert path.stat().st_size <= pkg.MAX_ZIP_BYTES
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        assert "main.py" in names and "acquirekit/agent/runtime/app.py" in names
        assert not [n for n in names if "__pycache__" in n]
        native = [n for n in names if n.endswith(".so") or ".so." in n]
        assert native and not [n for n in native if "x86_64" in n or "darwin" in n]
        assert archive.read("bin/opentelemetry-instrument").startswith(b"#!/usr/bin/env python3")
        assert sum(i.file_size for i in archive.infolist()) <= pkg.MAX_UNZIPPED_BYTES
