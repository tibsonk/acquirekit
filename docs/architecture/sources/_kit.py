"""Tiny diagram renderer: AWS Architecture Icons, group boxes, orthogonal arrows.

Why not Graphviz: Graphviz cannot place edge labels on orthogonal routes, ships an
older icon set through the ``diagrams`` package, and needs a system install. This kit
draws every element from explicit coordinates, so arrows are always straight or at right
angles, always start and end on the icon edge, and never cross a label. It needs only
Pillow. One scene is written twice: SVG (docs site) and PNG (README).

Style (see docs/architecture/README.md):
  * white background, dark text, official AWS group boxes with the group icon at the
    top-left corner (AWS Cloud, Region, account, VPC, dashed logical group)
  * numbered black circles beside the arrows, explained in a legend under the diagram
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from PIL import Image, ImageDraw, ImageFont

from _icons import GROUP_ICONS, ICONS, IconPackage

INK = "#232F3E"
SCALE = 2  # PNG pixels per drawing unit
ICON = 64
FONT = 14
Side = Literal["n", "e", "s", "w"]

GROUP_STYLES: dict[str, dict[str, object]] = {
    "cloud": {"stroke": "#232F3E", "dash": False, "icon": "cloud"},
    "region": {"stroke": "#00A4A6", "dash": True, "icon": "region"},
    "account": {"stroke": "#E7157B", "dash": False, "icon": "account"},
    "vpc": {"stroke": "#8C4FFF", "dash": False, "icon": "vpc"},
    "logical": {"stroke": "#7D8998", "dash": True, "icon": None},
    "logical_bottom": {"stroke": "#7D8998", "dash": True, "icon": None, "bottom": True},
}


@dataclass
class Node:
    key: str
    x: float  # centre of the icon
    y: float
    icon: str
    label: str
    label_above: bool = False
    size: int = ICON

    def anchor(self, side: Side, offset: float = 0) -> tuple[float, float]:
        h = self.size / 2
        if side == "e":
            return (self.x + h, self.y + offset)
        if side == "w":
            return (self.x - h, self.y + offset)
        if side == "n":
            return (self.x + offset, self.y - h)
        return (self.x + offset, self.y + h)


@dataclass
class Edge:
    points: list[tuple[float, float]]
    dashed: bool = False
    both: bool = False
    badge: tuple[int, tuple[float, float]] | None = None


@dataclass
class Group:
    kind: str
    x: float
    y: float
    w: float
    h: float
    label: str


@dataclass
class Diagram:
    name: str
    width: int
    height: int
    nodes: dict[str, Node] = field(default_factory=dict)
    groups: list[Group] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    texts: list[tuple[float, float, str, int, str]] = field(default_factory=list)
    legend: list[str] = field(default_factory=list)

    # ---- building -----------------------------------------------------------------
    def group(self, kind: str, x: float, y: float, w: float, h: float, label: str) -> None:
        if kind not in GROUP_STYLES:
            raise ValueError(f"unknown group kind {kind}")
        self.groups.append(Group(kind, x, y, w, h, label))

    def node(
        self,
        key: str,
        x: float,
        y: float,
        icon: str,
        label: str,
        *,
        above: bool = False,
        size: int = ICON,
    ) -> Node:
        if icon not in ICONS:
            raise ValueError(f"icon {icon!r} is not an official AWS icon key (see _icons.py)")
        n = Node(key, x, y, icon, label, above, size)
        self.nodes[key] = n
        return n

    def text(self, x: float, y: float, s: str, size: int = FONT, anchor: str = "middle") -> None:
        self.texts.append((x, y, s, size, anchor))

    def edge(
        self,
        a: str,
        a_side: Side,
        b: str,
        b_side: Side,
        *,
        via: list[tuple[float, float]] | None = None,
        a_off: float = 0,
        b_off: float = 0,
        dashed: bool = False,
        both: bool = False,
        badge: int | None = None,
        badge_at: tuple[float, float] | None = None,
    ) -> None:
        """Draw an orthogonal arrow from the edge of node ``a`` to the edge of node ``b``.

        ``via`` lists corner points. Missing corners are added so every segment is
        horizontal or vertical: the first segment leaves ``a`` along its side, the last
        arrives at ``b`` along its side.
        """
        start = self.nodes[a].anchor(a_side, a_off)
        end = self.nodes[b].anchor(b_side, b_off)
        pts = [start, *(via or []), end]
        out = [pts[0]]
        last_i = len(pts) - 1
        prev_h = a_side in ("e", "w")  # direction of the segment before this pair
        for i in range(1, len(pts)):
            p, q = out[-1], pts[i]
            if p[0] != q[0] and p[1] != q[1]:
                first_h = prev_h if i == 1 else not prev_h
                if i == last_i:
                    first_h = b_side in ("n", "s")  # last leg runs along the arrival side
                    if i == 1 and first_h != prev_h:
                        raise ValueError(f"edge {a}->{b} needs a via point")
                out.append((q[0], p[1]) if first_h else (p[0], q[1]))
                prev_h = not first_h
            else:
                prev_h = p[1] == q[1]
            out.append(q)
        out = _dedupe(out)
        for p, q in zip(out, out[1:]):
            if p[0] != q[0] and p[1] != q[1]:
                raise ValueError(f"edge {a}->{b} has a diagonal segment {p}->{q}")
        bd = None
        if badge is not None:
            bd = (badge, badge_at or _default_badge(out))
        self.edges.append(Edge(out, dashed, both, bd))

    def step(self, text: str) -> None:
        self.legend.append(text)

    # ---- output -------------------------------------------------------------------
    def _legend_height(self) -> int:
        return 40 + 26 * len(self.legend) if self.legend else 0

    def total_height(self) -> int:
        return self.height + self._legend_height()

    def render(self, out_dir: Path, pkg: IconPackage) -> None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{self.name}.svg").write_text(self._svg(pkg), encoding="utf-8")
        self._png(pkg).save(out_dir / f"{self.name}.png", optimize=True)

    # ---- SVG ----------------------------------------------------------------------
    def _svg(self, pkg: IconPackage) -> str:
        w, h = self.width, self.total_height()
        o = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
            f'viewBox="0 0 {w} {h}" font-family="Helvetica, Arial, sans-serif">',
            f'<title>{_esc(self.name)}</title>',
            f'<rect width="{w}" height="{h}" fill="#fff"/>',
            '<defs><marker id="ah" markerWidth="10" markerHeight="8" refX="9" refY="4" '
            'orient="auto" markerUnits="userSpaceOnUse">'
            f'<path d="M0,0 L10,4 L0,8 z" fill="{INK}"/></marker></defs>',
        ]
        for g in self.groups:
            st = GROUP_STYLES[g.kind]
            dash = ' stroke-dasharray="7 5"' if st["dash"] else ""
            o.append(
                f'<rect class="group" x="{g.x}" y="{g.y}" width="{g.w}" height="{g.h}" '
                f'fill="none" stroke="{st["stroke"]}" stroke-width="2"{dash}/>'
            )
            tx = g.x + (40 if st["icon"] else 0) + 10
            if st["icon"]:
                stem = GROUP_ICONS[str(st["icon"])]
                o.append(_svg_image(pkg.svg(stem), stem, g.x, g.y, 32))
                o.append(_svg_text(tx, g.y + 21, g.label, 15, "start"))
            else:
                o.append(_svg_text(g.x + g.w / 2, g.y + g.h - 10 if st.get("bottom") else g.y + 22, g.label, 14, "middle"))
        for e in self.edges:
            pts = " ".join(f"{x:g},{y:g}" for x, y in e.points)
            dash = ' stroke-dasharray="6 4"' if e.dashed else ""
            start = ' marker-start="url(#ah)"' if e.both else ""
            o.append(
                f'<polyline class="edge" points="{pts}" fill="none" stroke="{INK}" '
                f'stroke-width="2"{dash}{start} marker-end="url(#ah)"/>'
            )
        for n in self.nodes.values():
            stem = ICONS[n.icon]
            o.append(_svg_image(pkg.svg(stem), stem, n.x - n.size / 2, n.y - n.size / 2, n.size))
            ly = n.y - n.size / 2 - 8 - 17 * (n.label.count("\n")) if n.label_above else (
                n.y + n.size / 2 + 18
            )
            for i, line in enumerate(n.label.split("\n")):
                o.append(_svg_text(n.x, ly + 17 * i, line, FONT, "middle"))
        for x, y, s, size, anchor in self.texts:
            o.append(_svg_text(x, y, s, size, anchor))
        for e in self.edges:
            if e.badge:
                num, (bx, by) = e.badge
                o.append(f'<circle cx="{bx}" cy="{by}" r="14" fill="{INK}"/>')
                o.append(_svg_text(bx, by + 5, str(num), 15, "middle", "#fff"))
        o += self._legend_svg()
        o.append("</svg>")
        return "\n".join(o)

    def _legend_svg(self) -> list[str]:
        o: list[str] = []
        y0 = self.height + 30
        for i, line in enumerate(self.legend):
            y = y0 + 26 * i
            o.append(f'<circle cx="34" cy="{y}" r="11" fill="{INK}"/>')
            o.append(_svg_text(34, y + 5, str(i + 1), 13, "middle", "#fff"))
            o.append(_svg_text(54, y + 5, line, 14, "start"))
        return o

    # ---- PNG ----------------------------------------------------------------------
    def _png(self, pkg: IconPackage) -> Image.Image:
        s = SCALE
        im = Image.new("RGB", (self.width * s, self.total_height() * s), "white")
        d = ImageDraw.Draw(im)

        def font(size: int) -> ImageFont.FreeTypeFont:
            return ImageFont.load_default(size * s)

        def line(pts: list[tuple[float, float]], dashed: bool = False, color: str = INK) -> None:
            pts2 = [(x * s, y * s) for x, y in pts]
            if not dashed:
                d.line(pts2, fill=color, width=2 * s, joint="curve")
                return
            for p, q in zip(pts2, pts2[1:]):
                _dashed_segment(d, p, q, 6 * s, 4 * s, color, 2 * s)

        def paste(stem: str, x: float, y: float, size: float) -> None:
            ic = Image.open(_bytes_io(pkg.png(stem))).convert("RGBA")
            ic = ic.resize((round(size * s), round(size * s)), Image.Resampling.LANCZOS)
            im.paste(ic, (round(x * s), round(y * s)), ic)

        for g in self.groups:
            st = GROUP_STYLES[g.kind]
            box = [g.x * s, g.y * s, (g.x + g.w) * s, (g.y + g.h) * s]
            stroke = str(st["stroke"])
            if st["dash"]:
                _dashed_rect(d, box, 7 * s, 5 * s, stroke, 2 * s)
            else:
                d.rectangle(box, outline=stroke, width=2 * s)
            if st["icon"]:
                paste(GROUP_ICONS[str(st["icon"])], g.x, g.y, 32)
                d.text(((g.x + 50) * s, (g.y + 16) * s), g.label, fill=INK, font=font(15), anchor="lm")
            else:
                d.text(((g.x + g.w / 2) * s, ((g.y + g.h - 15) if st.get("bottom") else (g.y + 17)) * s), g.label, fill=INK, font=font(14), anchor="mm")
        for e in self.edges:
            line(e.points, e.dashed)
            _arrowhead(d, e.points[-2], e.points[-1], s)
            if e.both:
                _arrowhead(d, e.points[1], e.points[0], s)
        for n in self.nodes.values():
            paste(ICONS[n.icon], n.x - n.size / 2, n.y - n.size / 2, n.size)
            ly = n.y - n.size / 2 - 8 - 17 * n.label.count("\n") if n.label_above else (
                n.y + n.size / 2 + 18
            )
            for i, ln in enumerate(n.label.split("\n")):
                d.text((n.x * s, (ly + 17 * i - 5) * s), ln, fill=INK, font=font(FONT), anchor="mm")
        for x, y, t, size, anchor in self.texts:
            d.text((x * s, (y - size * 0.35) * s), t, fill=INK, font=font(size),
                   anchor="lm" if anchor == "start" else "mm")
        for e in self.edges:
            if e.badge:
                num, (bx, by) = e.badge
                _badge(d, bx, by, 14, str(num), font(15), s)
        y0 = self.height + 30
        for i, ln in enumerate(self.legend):
            y = y0 + 26 * i
            _badge(d, 34, y, 11, str(i + 1), font(13), s)
            d.text((54 * s, y * s), ln, fill=INK, font=font(14), anchor="lm")
        return im


# ---- helpers ----------------------------------------------------------------------
def _dedupe(pts: list[tuple[float, float]]) -> list[tuple[float, float]]:
    out = [pts[0]]
    for p in pts[1:]:
        if p != out[-1]:
            out.append(p)
    # drop middle points of collinear runs
    i = 1
    while i < len(out) - 1:
        a, b, c = out[i - 1], out[i], out[i + 1]
        if (a[0] == b[0] == c[0]) or (a[1] == b[1] == c[1]):
            out.pop(i)
        else:
            i += 1
    return out


def _default_badge(pts: list[tuple[float, float]]) -> tuple[float, float]:
    """Beside the longest segment, 20 units off its line."""
    best = max(zip(pts, pts[1:]), key=lambda pq: abs(pq[0][0] - pq[1][0]) + abs(pq[0][1] - pq[1][1]))
    (x1, y1), (x2, y2) = best
    mx, my = (x1 + x2) / 2, (y1 + y2) / 2
    return (mx, my - 20) if y1 == y2 else (mx + 20, my)


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _svg_text(x: float, y: float, s: str, size: int, anchor: str, fill: str = INK) -> str:
    return f'<text x="{x:g}" y="{y:g}" font-size="{size}" text-anchor="{anchor}" fill="{fill}">{_esc(s)}</text>'


def _svg_image(svg: bytes, stem: str, x: float, y: float, size: float) -> str:
    uri = base64.b64encode(svg).decode("ascii")
    return (
        f'<image data-aws-icon="{stem}" x="{x:g}" y="{y:g}" width="{size:g}" height="{size:g}" '
        f'href="data:image/svg+xml;base64,{uri}"/>'
    )


def _bytes_io(b: bytes):  # type: ignore[no-untyped-def]
    import io

    return io.BytesIO(b)


def _badge(d: ImageDraw.ImageDraw, x: float, y: float, r: float, t: str, f, s: int) -> None:  # type: ignore[no-untyped-def]
    d.ellipse([(x - r) * s, (y - r) * s, (x + r) * s, (y + r) * s], fill=INK)
    d.text((x * s, y * s), t, fill="white", font=f, anchor="mm")


def _arrowhead(d: ImageDraw.ImageDraw, p: tuple[float, float], q: tuple[float, float], s: int) -> None:
    """Filled triangle at q, pointing away from p (axis-aligned)."""
    L, W = 10, 4
    if p[0] == q[0]:
        sgn = 1 if q[1] > p[1] else -1
        tri = [(q[0], q[1]), (q[0] - W, q[1] - sgn * L), (q[0] + W, q[1] - sgn * L)]
    else:
        sgn = 1 if q[0] > p[0] else -1
        tri = [(q[0], q[1]), (q[0] - sgn * L, q[1] - W), (q[0] - sgn * L, q[1] + W)]
    d.polygon([(x * s, y * s) for x, y in tri], fill=INK)


def _dashed_segment(d, p, q, on, off, color, width) -> None:  # type: ignore[no-untyped-def]
    length = abs(q[0] - p[0]) + abs(q[1] - p[1])
    if length == 0:
        return
    dx, dy = (q[0] - p[0]) / length, (q[1] - p[1]) / length
    t = 0.0
    while t < length:
        e = min(t + on, length)
        d.line([(p[0] + dx * t, p[1] + dy * t), (p[0] + dx * e, p[1] + dy * e)], fill=color, width=width)
        t += on + off


def _dashed_rect(d, box, on, off, color, width) -> None:  # type: ignore[no-untyped-def]
    x0, y0, x1, y1 = box
    for p, q in (((x0, y0), (x1, y0)), ((x1, y0), (x1, y1)), ((x1, y1), (x0, y1)), ((x0, y1), (x0, y0))):
        _dashed_segment(d, p, q, on, off, color, width)


OUT_DIR = Path(__file__).resolve().parents[2] / "images"


def save(d: Diagram) -> None:
    """Write ``docs/images/<name>.svg`` and ``.png`` (the package is fetched on first use)."""
    d.render(OUT_DIR, IconPackage())
    print(f"wrote {d.name}")
