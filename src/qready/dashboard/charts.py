"""Server-side SVG geometry, so the dashboard needs no JavaScript."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Point:
    x: float
    y: float
    label: str
    value: float


def line_points(
    values: list[tuple[str, float]], *, width: int = 640, height: int = 180, pad: int = 24
) -> list[Point]:
    """Maps (label, value in [0, 100]) pairs to SVG coordinates, left to right."""
    if not values:
        return []
    step = (width - 2 * pad) / max(len(values) - 1, 1)
    usable = height - 2 * pad
    out = []
    for i, (label, value) in enumerate(values):
        clamped = min(max(value, 0.0), 100.0)
        out.append(Point(pad + i * step, pad + usable * (1 - clamped / 100), label, value))
    return out


def polyline(points: list[Point]) -> str:
    return " ".join(f"{p.x:.1f},{p.y:.1f}" for p in points)


def bar_widths(counts: dict[str, int], *, width: int = 300) -> dict[str, float]:
    top = max(counts.values(), default=0)
    if top == 0:
        return dict.fromkeys(counts, 0.0)
    return {k: width * v / top for k, v in counts.items()}
