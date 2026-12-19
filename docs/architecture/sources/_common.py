"""Shared settings for the architecture diagrams.

Only official AWS Architecture Icons are allowed (``diagrams.aws.*``). The
``diagrams`` package bundles the AWS icon set. See docs/architecture/README.md.
"""

from __future__ import annotations

from pathlib import Path

OUT_DIR = Path(__file__).resolve().parents[2] / "images"

GRAPH_ATTR = {
    "fontname": "Helvetica",
    "fontsize": "20",
    "pad": "0.5",
    "nodesep": "0.8",
    "ranksep": "1.0",
    "bgcolor": "white",
    "splines": "spline",  # ortho cannot place edge labels; they float away from the edge
}
NODE_ATTR = {"fontname": "Helvetica", "fontsize": "13"}
EDGE_ATTR = {"fontname": "Helvetica", "fontsize": "12"}
PARENT_CLUSTER = {"bgcolor": "#FDEBF1", "pencolor": "#CD2264", "fontname": "Helvetica"}
ACQUIRED_CLUSTER = {"bgcolor": "#E8F3FA", "pencolor": "#147EBA", "fontname": "Helvetica"}
PLAIN_CLUSTER = {"bgcolor": "#F5F5F5", "pencolor": "#7D8998", "fontname": "Helvetica"}
