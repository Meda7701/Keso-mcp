# SPDX-License-Identifier: GPL-3.0-or-later
"""Tray icons drawn with Pillow (no binary file in the repository)."""

from __future__ import annotations

from PIL import Image, ImageDraw

from .probe import Status

COLORS = {
    Status.OK: (46, 160, 67),
    Status.DEGRADED: (230, 140, 20),
    Status.DOWN: (210, 45, 45),
    Status.UNKNOWN: (140, 140, 140),
    Status.CLOSED: (140, 140, 140),
}


def make_icon(status: Status, size: int = 64) -> Image.Image:
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    margin = size // 16
    draw.ellipse((margin, margin, size - margin, size - margin),
                 fill=COLORS[status] + (255,), outline=(255, 255, 255, 255), width=max(1, size // 20))
    # A "K" so the icon is recognisable among the others.
    w = max(2, size // 9)
    left, top, bottom = size * 0.34, size * 0.26, size * 0.74
    mid = size / 2
    draw.line((left, top, left, bottom), fill="white", width=w)
    draw.line((left, mid, size * 0.68, top), fill="white", width=w)
    draw.line((left + w / 2, mid - w / 2, size * 0.68, bottom), fill="white", width=w)
    return image
