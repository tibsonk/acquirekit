"""Render every diagram source in this directory (``make diagrams``).

Needs Pillow only (``pip install -e ".[docs]"``). The first run downloads the official AWS
icon package (pinned SHA-256) into ``~/.cache/acquirekit``. Set ``AWS_ICONS_ZIP`` to use a
local copy.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    for src in sorted(HERE.glob("*.py")):
        if src.name.startswith("_") or src.name == Path(__file__).name:
            continue
        print(f"rendering {src.name}")
        result = subprocess.run([sys.executable, str(src)], cwd=HERE, check=False)
        if result.returncode != 0:
            return result.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
