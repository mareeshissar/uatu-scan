"""Shared helpers: colour parsing, WCAG contrast, small utilities."""
from __future__ import annotations

import re

NAMED = {
    "white": (255, 255, 255), "black": (0, 0, 0), "red": (255, 0, 0), "green": (0, 128, 0),
    "blue": (0, 0, 255), "yellow": (255, 255, 0), "gray": (128, 128, 128), "grey": (128, 128, 128),
    "silver": (192, 192, 192), "whitesmoke": (245, 245, 245), "snow": (255, 250, 250),
    "ivory": (255, 255, 240), "ghostwhite": (248, 248, 255), "azure": (240, 255, 255),
    "aliceblue": (240, 248, 255), "mintcream": (245, 255, 250), "floralwhite": (255, 250, 240),
    "linen": (250, 240, 230), "seashell": (255, 245, 238), "honeydew": (240, 255, 240),
    "lightgray": (211, 211, 211), "lightgrey": (211, 211, 211), "gainsboro": (220, 220, 220),
    "navy": (0, 0, 128), "maroon": (128, 0, 0), "purple": (128, 0, 128), "teal": (0, 128, 128),
    "olive": (128, 128, 0), "orange": (255, 165, 0), "beige": (245, 245, 220),
}
# Word highlight colour names
WORD_HIGHLIGHT = {
    "yellow": (255, 255, 0), "green": (0, 255, 0), "cyan": (0, 255, 255), "magenta": (255, 0, 255),
    "blue": (0, 0, 255), "red": (255, 0, 0), "darkBlue": (0, 0, 139), "darkCyan": (0, 139, 139),
    "darkGreen": (0, 100, 0), "darkMagenta": (139, 0, 139), "darkRed": (139, 0, 0),
    "darkYellow": (128, 128, 0), "darkGray": (169, 169, 169), "lightGray": (211, 211, 211),
    "black": (0, 0, 0), "white": (255, 255, 255),
}

CONTRAST_HIDDEN = 1.25   # below this ratio text is effectively invisible
CONTRAST_FAINT = 1.6     # below this it is very hard to see


def parse_color(v):
    """Return (r, g, b, alpha) or None. Accepts hex, rgb(a), hsl is ignored."""
    if v is None:
        return None
    if isinstance(v, (tuple, list)):
        return tuple(v) if len(v) == 4 else (*v, 1.0)
    v = str(v).strip().lower().replace("!important", "").strip()
    if v in ("transparent",):
        return (0, 0, 0, 0.0)
    if v in NAMED:
        return (*NAMED[v], 1.0)
    m = re.fullmatch(r"#?([0-9a-f]{3,8})", v)
    if m:
        h = m.group(1)
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        if len(h) == 6:
            return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0)
        if len(h) == 8:
            return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), int(h[6:8], 16) / 255)
    m = re.fullmatch(r"rgba?\(\s*([\d.]+)%?[\s,]+([\d.]+)%?[\s,]+([\d.]+)%?(?:[\s,/]+([\d.]+%?))?\s*\)", v)
    if m:
        a = m.group(4)
        alpha = 1.0
        if a:
            alpha = float(a[:-1]) / 100 if a.endswith("%") else float(a)
        return (float(m.group(1)), float(m.group(2)), float(m.group(3)), alpha)
    return None


def _lin(c):
    c = c / 255
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def luminance(rgb):
    r, g, b = rgb[:3]
    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def blend(fg, bg):
    a = fg[3] if len(fg) > 3 else 1.0
    return tuple(fg[i] * a + bg[i] * (1 - a) for i in range(3)) + (1.0,)


def contrast(fg, bg):
    """WCAG contrast ratio, alpha-blending fg over bg."""
    if fg is None or bg is None:
        return None
    bg = bg if len(bg) < 4 or bg[3] >= 1 else blend(bg, (255, 255, 255, 1))
    fg = blend(fg, bg)
    l1, l2 = luminance(fg), luminance(bg)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def pdf_color_to_rgb(c):
    """pdfplumber colour tuples: gray (1), RGB (3), CMYK (4)."""
    if c is None:
        return (0, 0, 0, 1.0)  # default fill is black
    if isinstance(c, (int, float)):
        c = (c,)
    c = [x for x in c if isinstance(x, (int, float))]
    if len(c) == 1:
        g = c[0] * 255
        return (g, g, g, 1.0)
    if len(c) == 3:
        return (c[0] * 255, c[1] * 255, c[2] * 255, 1.0)
    if len(c) == 4:
        cc, m, y, k = c
        return (255 * (1 - cc) * (1 - k), 255 * (1 - m) * (1 - k), 255 * (1 - y) * (1 - k), 1.0)
    return (0, 0, 0, 1.0)


def parse_length_px(v, base=16.0):
    """CSS length -> px (approx)."""
    if v is None:
        return None
    v = str(v).strip().lower().replace("!important", "").strip()
    m = re.match(r"(-?[\d.]+)\s*(px|pt|em|rem|%|vw|vh|cm|mm|in)?", v)
    if not m:
        return None
    n = float(m.group(1))
    u = m.group(2) or "px"
    return {"px": n, "pt": n * 1.333, "em": n * base, "rem": n * 16, "%": n * base / 100,
            "vw": n * 12.8, "vh": n * 7.2, "cm": n * 37.8, "mm": n * 3.78, "in": n * 96}[u]
