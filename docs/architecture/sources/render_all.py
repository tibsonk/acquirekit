"""Render every diagram source in this directory (``make diagrams``)."""

from __future__ import annotations

import base64
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMAGES = HERE.parent.parent / "images"
_HREF = re.compile(r'xlink:href="(/[^"]+\.png)"')


def inline_icons(svg: Path) -> None:
    """Embed icon PNGs as data URIs so the SVG has no local file paths."""

    def embed(match: re.Match[str]) -> str:
        data = base64.b64encode(Path(match.group(1)).read_bytes()).decode("ascii")
        return f'xlink:href="data:image/png;base64,{data}"'

    text = svg.read_text(encoding="utf-8")
    svg.write_text(_HREF.sub(embed, text), encoding="utf-8")


def main() -> int:
    for src in sorted(HERE.glob("*.py")):
        if src.name.startswith("_") or src.name == Path(__file__).name:
            continue
        print(f"rendering {src.name}")
        result = subprocess.run([sys.executable, str(src)], cwd=HERE, check=False)
        if result.returncode != 0:
            return result.returncode
    for svg in sorted(IMAGES.glob("*.svg")):
        inline_icons(svg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
