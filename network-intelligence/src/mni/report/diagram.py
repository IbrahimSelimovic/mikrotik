"""Positions for the network diagram, shared by both renderers."""

from __future__ import annotations

from dataclasses import dataclass

from ..model.findings import Severity
from .content import Diagram

_WIDTH, _BOX_H, _GAP = 680, 40, 10
_LEFT_W, _HUB_W, _RIGHT_W = 190, 150, 220


@dataclass(frozen=True, slots=True)
class Box:
    x: float
    y: float
    w: float
    h: float
    label: str
    detail: str = ""
    severity: Severity | None = None
    hub: bool = False


@dataclass(frozen=True, slots=True)
class Drawing:
    width: int
    height: float
    boxes: tuple[Box, ...]
    lines: tuple[tuple[float, float, float, float], ...]
    marked: bool


def _short(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def layout(diagram: Diagram) -> Drawing:
    rows = max(len(diagram.uplinks), len(diagram.networks), 1)
    height = rows * (_BOX_H + _GAP) + _GAP
    middle = height / 2
    hub_x = (_WIDTH - _RIGHT_W + _LEFT_W - _HUB_W) / 2
    boxes = [Box(hub_x, middle - 14, _HUB_W, 26, _short(diagram.router, 18), hub=True)]
    lines = []
    for nodes, x, width, anchor, limit in (
        (diagram.uplinks, 1, _LEFT_W, hub_x, 26),
        (diagram.networks, _WIDTH - _RIGHT_W - 1, _RIGHT_W, hub_x + _HUB_W, 30),
    ):
        top = middle - (len(nodes) * (_BOX_H + _GAP) - _GAP) / 2
        for i, node in enumerate(nodes):
            y = top + i * (_BOX_H + _GAP)
            boxes.append(Box(x, y, width, _BOX_H, _short(node.label, limit), _short(node.detail, limit), node.severity))
            edge = x + width if x < anchor else x
            lines.append((edge, y + _BOX_H / 2, anchor, middle - 1))
    return Drawing(_WIDTH, height, tuple(boxes), tuple(lines), any(b.severity for b in boxes))
