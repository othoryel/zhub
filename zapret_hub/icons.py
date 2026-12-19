"""Crisp 16px monochrome vector line icons rendered via QPainter (2x DPR).

Zero emojis, zero external icon files. All icons share one stroke weight and
round caps/joins for visual coherence.
"""

from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

ICON_NAMES: tuple[str, ...] = (
    "home",
    "services",
    "strategies",
    "vpn",
    "apps",
    "history",
    "config",
    "settings",
    "power",
    "refresh",
    "shield",
    "globe",
    "dns",
    "undo",
    "wrench",
    "plus",
    "trash",
    "copy",
    "save",
    "check",
    "alert",
    "x",
    "star",
    "star_filled",
    "palette",
    "clock",
    "play",
    "stop",
    "download",
    "upload",
    "sliders",
)


def _draw_star(p: QPainter, filled: bool = False) -> None:
    cx, cy = 8.0, 8.2
    outer, inner = 6.0, 2.7
    path = QPainterPath()
    for i in range(10):
        angle = math.radians(-90 + i * 36)
        r = outer if i % 2 == 0 else inner
        pt = QPointF(cx + r * math.cos(angle), cy + r * math.sin(angle))
        if i == 0:
            path.moveTo(pt)
        else:
            path.lineTo(pt)
    path.closeSubpath()
    if filled:
        p.setBrush(p.pen().color())
    p.drawPath(path)


def _draw_glyph(p: QPainter, name: str) -> None:
    """Draw icon geometry on a normalized 16x16 coordinate grid."""
    if name == "home":
        path = QPainterPath()
        path.moveTo(2.5, 7.2)
        path.lineTo(8.0, 2.4)
        path.lineTo(13.5, 7.2)
        p.drawPath(path)
        body = QPainterPath()
        body.moveTo(4.0, 6.4)
        body.lineTo(4.0, 13.4)
        body.lineTo(12.0, 13.4)
        body.lineTo(12.0, 6.4)
        p.drawPath(body)
    elif name == "services":
        for y in (3.0, 7.0, 11.0):
            p.drawRoundedRect(QRectF(2.5, y, 11.0, 2.2), 0.8, 0.8)
    elif name == "strategies":
        path = QPainterPath()
        path.moveTo(2.5, 11.5)
        path.lineTo(6.0, 7.0)
        path.lineTo(9.2, 9.5)
        path.lineTo(13.5, 4.0)
        p.drawPath(path)
        head = QPainterPath()
        head.moveTo(10.8, 4.0)
        head.lineTo(13.5, 4.0)
        head.lineTo(13.5, 6.7)
        p.drawPath(head)
    elif name == "vpn":
        p.drawEllipse(QRectF(2.5, 2.5, 11.0, 11.0))
        p.drawEllipse(QRectF(5.5, 2.5, 5.0, 11.0))
        p.drawLine(QPointF(2.8, 8.0), QPointF(13.2, 8.0))
    elif name == "apps":
        for x in (2.6, 9.0):
            for y in (2.6, 9.0):
                p.drawRoundedRect(QRectF(x, y, 4.4, 4.4), 1.0, 1.0)
    elif name == "history":
        p.drawArc(QRectF(2.5, 2.5, 11.0, 11.0), 40 * 16, 280 * 16)
        p.drawLine(QPointF(8.0, 5.0), QPointF(8.0, 8.2))
        p.drawLine(QPointF(8.0, 8.2), QPointF(10.5, 9.7))
        arrow = QPainterPath()
        arrow.moveTo(2.4, 3.0)
        arrow.lineTo(2.8, 6.2)
        arrow.lineTo(5.8, 5.2)
        p.drawPath(arrow)
    elif name == "config":
        # Code / brackets + slider bar
        left = QPainterPath()
        left.moveTo(5.4, 4.2)
        left.lineTo(2.4, 8.0)
        left.lineTo(5.4, 11.8)
        p.drawPath(left)
        right = QPainterPath()
        right.moveTo(10.6, 4.2)
        right.lineTo(13.6, 8.0)
        right.lineTo(10.6, 11.8)
        p.drawPath(right)
        p.drawLine(QPointF(9.1, 3.2), QPointF(6.9, 12.8))
    elif name == "settings":
        p.drawEllipse(QRectF(5.5, 5.5, 5.0, 5.0))
        for i in range(8):
            angle = math.radians(i * 45)
            x1 = 8.0 + 4.0 * math.cos(angle)
            y1 = 8.0 + 4.0 * math.sin(angle)
            x2 = 8.0 + 6.0 * math.cos(angle)
            y2 = 8.0 + 6.0 * math.sin(angle)
            p.drawLine(QPointF(x1, y1), QPointF(x2, y2))
    elif name == "power":
        p.drawArc(QRectF(3.0, 3.5, 10.0, 10.0), 130 * 16, 280 * 16)
        p.drawLine(QPointF(8.0, 2.2), QPointF(8.0, 7.6))
    elif name == "refresh":
        p.drawArc(QRectF(2.8, 2.8, 10.4, 10.4), 35 * 16, 290 * 16)
        head = QPainterPath()
        head.moveTo(10.6, 2.2)
        head.lineTo(13.0, 4.6)
        head.lineTo(10.2, 5.4)
        p.drawPath(head)
    elif name == "shield":
        path = QPainterPath()
        path.moveTo(8.0, 2.2)
        path.lineTo(13.0, 4.1)
        path.lineTo(13.0, 8.1)
        path.quadTo(13.0, 11.7, 8.0, 13.8)
        path.quadTo(3.0, 11.7, 3.0, 8.1)
        path.lineTo(3.0, 4.1)
        path.closeSubpath()
        p.drawPath(path)
    elif name == "globe":
        p.drawEllipse(QRectF(2.5, 2.5, 11.0, 11.0))
        p.drawEllipse(QRectF(5.5, 2.5, 5.0, 11.0))
        p.drawLine(QPointF(2.8, 8.0), QPointF(13.2, 8.0))
    elif name == "dns":
        p.drawEllipse(QRectF(6.5, 2.2, 3.0, 3.0))
        p.drawEllipse(QRectF(2.2, 10.8, 3.0, 3.0))
        p.drawEllipse(QRectF(10.8, 10.8, 3.0, 3.0))
        p.drawLine(QPointF(8.0, 5.2), QPointF(8.0, 8.2))
        p.drawLine(QPointF(3.7, 10.8), QPointF(8.0, 8.2))
        p.drawLine(QPointF(12.3, 10.8), QPointF(8.0, 8.2))
    elif name == "undo":
        head = QPainterPath()
        head.moveTo(5.6, 3.4)
        head.lineTo(2.8, 6.2)
        head.lineTo(5.6, 9.0)
        p.drawPath(head)
        arc = QPainterPath()
        arc.moveTo(2.8, 6.2)
        arc.lineTo(9.8, 6.2)
        arc.quadTo(13.2, 6.2, 13.2, 9.6)
        arc.quadTo(13.2, 12.8, 9.8, 12.8)
        arc.lineTo(6.2, 12.8)
        p.drawPath(arc)
    elif name == "wrench":
        p.drawLine(QPointF(3.5, 12.5), QPointF(9.6, 6.4))
        p.drawArc(QRectF(8.4, 2.4, 5.2, 5.2), -20 * 16, 250 * 16)
    elif name == "plus":
        p.drawLine(QPointF(8.0, 3.0), QPointF(8.0, 13.0))
        p.drawLine(QPointF(3.0, 8.0), QPointF(13.0, 8.0))
    elif name == "trash":
        p.drawLine(QPointF(2.8, 4.4), QPointF(13.2, 4.4))
        p.drawLine(QPointF(6.2, 2.4), QPointF(9.8, 2.4))
        body = QPainterPath()
        body.moveTo(4.2, 4.4)
        body.lineTo(4.9, 13.2)
        body.lineTo(11.1, 13.2)
        body.lineTo(11.8, 4.4)
        p.drawPath(body)
        p.drawLine(QPointF(6.8, 6.8), QPointF(6.8, 10.8))
        p.drawLine(QPointF(9.2, 6.8), QPointF(9.2, 10.8))
    elif name == "copy":
        p.drawRoundedRect(QRectF(5.5, 5.5, 7.8, 7.8), 1.4, 1.4)
        back = QPainterPath()
        back.moveTo(10.5, 5.5)
        back.lineTo(10.5, 3.8)
        back.quadTo(10.5, 2.7, 9.4, 2.7)
        back.lineTo(3.8, 2.7)
        back.quadTo(2.7, 2.7, 2.7, 3.8)
        back.lineTo(2.7, 9.4)
        back.quadTo(2.7, 10.5, 3.8, 10.5)
        back.lineTo(5.5, 10.5)
        p.drawPath(back)
    elif name == "save":
        path = QPainterPath()
        path.moveTo(2.8, 2.8)
        path.lineTo(11.0, 2.8)
        path.lineTo(13.2, 5.0)
        path.lineTo(13.2, 13.2)
        path.lineTo(2.8, 13.2)
        path.closeSubpath()
        p.drawPath(path)
        p.drawRect(QRectF(5.2, 2.8, 5.2, 3.2))
        p.drawRect(QRectF(5.0, 9.0, 6.0, 4.2))
    elif name == "check":
        path = QPainterPath()
        path.moveTo(3.0, 8.4)
        path.lineTo(6.4, 11.8)
        path.lineTo(13.2, 4.4)
        p.drawPath(path)
    elif name == "alert":
        tri = QPainterPath()
        tri.moveTo(8.0, 2.5)
        tri.lineTo(13.6, 12.8)
        tri.lineTo(2.4, 12.8)
        tri.closeSubpath()
        p.drawPath(tri)
        p.drawLine(QPointF(8.0, 6.4), QPointF(8.0, 9.4))
        p.drawPoint(QPointF(8.0, 11.2))
    elif name == "x":
        p.drawLine(QPointF(3.8, 3.8), QPointF(12.2, 12.2))
        p.drawLine(QPointF(12.2, 3.8), QPointF(3.8, 12.2))
    elif name == "star":
        _draw_star(p, filled=False)
    elif name == "star_filled":
        _draw_star(p, filled=True)
    elif name == "palette":
        p.drawEllipse(QRectF(2.5, 2.5, 11.0, 11.0))
        color = p.pen().color()
        p.setBrush(color)
        for pt in ((5.8, 6.2), (8.2, 4.8), (10.6, 6.6), (6.4, 9.6)):
            p.drawEllipse(QPointF(pt[0], pt[1]), 0.85, 0.85)
    elif name == "clock":
        p.drawEllipse(QRectF(2.5, 2.5, 11.0, 11.0))
        p.drawLine(QPointF(8.0, 4.6), QPointF(8.0, 8.2))
        p.drawLine(QPointF(8.0, 8.2), QPointF(10.6, 9.8))
    elif name == "play":
        tri = QPainterPath()
        tri.moveTo(4.6, 3.0)
        tri.lineTo(12.8, 8.0)
        tri.lineTo(4.6, 13.0)
        tri.closeSubpath()
        p.drawPath(tri)
    elif name == "stop":
        p.drawRoundedRect(QRectF(3.6, 3.6, 8.8, 8.8), 1.4, 1.4)
    elif name == "download":
        p.drawLine(QPointF(8.0, 2.4), QPointF(8.0, 10.2))
        head = QPainterPath()
        head.moveTo(5.0, 7.6)
        head.lineTo(8.0, 10.6)
        head.lineTo(11.0, 7.6)
        p.drawPath(head)
        p.drawLine(QPointF(3.0, 13.0), QPointF(13.0, 13.0))
    elif name == "upload":
        p.drawLine(QPointF(8.0, 10.6), QPointF(8.0, 2.8))
        head = QPainterPath()
        head.moveTo(5.0, 5.4)
        head.lineTo(8.0, 2.4)
        head.lineTo(11.0, 5.4)
        p.drawPath(head)
        p.drawLine(QPointF(3.0, 13.0), QPointF(13.0, 13.0))
    elif name == "sliders":
        for y, kx in ((4.0, 6.0), (8.0, 10.4), (12.0, 5.2)):
            p.drawLine(QPointF(2.5, y), QPointF(13.5, y))
            p.setBrush(p.pen().color())
            p.drawEllipse(QPointF(kx, y), 1.3, 1.3)
            p.setBrush(Qt.NoBrush)
    else:
        raise KeyError(f"Unknown icon name: {name!r}")


def render_pixmap(
    name: str,
    color: str,
    size: int = 16,
    stroke_width: float = 1.5,
    dpr: float = 2.0,
) -> QPixmap:
    """Render a vector line icon to a crisp high-DPI QPixmap."""
    px_size = max(1, int(round(size * dpr)))
    pm = QPixmap(px_size, px_size)
    pm.fill(Qt.transparent)
    pm.setDevicePixelRatio(dpr)

    p = QPainter(pm)
    try:
        p.setRenderHint(QPainter.Antialiasing, True)
        scale = size / 16.0
        p.scale(scale, scale)
        pen = QPen(QColor(color), stroke_width / scale if scale else stroke_width)
        pen.setCapStyle(Qt.RoundCap)
        pen.setJoinStyle(Qt.RoundJoin)
        p.setPen(pen)
        p.setBrush(Qt.NoBrush)
        _draw_glyph(p, name)
    finally:
        p.end()

    return pm


def render_icon(
    name: str,
    color: str,
    size: int = 16,
    stroke_width: float = 1.5,
) -> QIcon:
    """Render a vector line icon to a QIcon."""
    icon = QIcon()
    icon.addPixmap(render_pixmap(name, color, size=size, stroke_width=stroke_width, dpr=1.0))
    icon.addPixmap(render_pixmap(name, color, size=size, stroke_width=stroke_width, dpr=2.0))
    return icon
