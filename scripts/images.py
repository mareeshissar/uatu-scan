"""Light image checks (Pillow, which pdfplumber already installs).

Used for standalone image files and for every image found inside a PDF,
Word file, HTML/Markdown page (data: URIs) or text/JSON.

Checks:
  * metadata text: EXIF, PNG text chunks, JPEG/GIF comments, XMP
  * data appended after the end-of-image marker
  * faint marks close to the background colour (possible low-contrast text),
    ignoring the anti-aliasing and compression noise around visible marks
Then it saves the image (and a contrast-boosted "reveal" view) so the agent
can look at it with its own vision. Text inside the picture is never read by
a script here: that is the agent's visual read (SKILL.md, Step 3).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import io
import os
import re

from textcheck import finding, scan_text

try:
    from PIL import Image, ImageChops, ImageFilter
except Exception:  # pragma: no cover
    Image = None

EXIF_TEXT_TAGS = {0x010E: "ImageDescription", 0x013B: "Artist", 0x8298: "Copyright", 0x0131: "Software",
                  0x9286: "UserComment", 0x9C9B: "XPTitle", 0x9C9C: "XPComment", 0x9C9D: "XPAuthor",
                  0x9C9E: "XPKeywords", 0x9C9F: "XPSubject", 0x010D: "DocumentName"}
SKIP_INFO = {"exif", "icc_profile", "dpi", "gamma", "transparency", "duration", "loop", "background",
             "interlace", "aspect", "jfif", "jfif_version", "jfif_unit", "jfif_density", "progressive",
             "progression", "adobe", "adobe_transform", "srgb", "chromaticity", "mp", "photoshop"}
MIN_VISUAL = 24          # images smaller than this (px, both sides) cannot carry readable text
DATA_URI_RX = re.compile(r"data:image/(png|jpe?g|gif|webp|bmp|svg\+xml);base64,([A-Za-z0-9+/=\s]{40,})", re.I)


def is_image(data: bytes) -> bool:
    h = data[:12]
    return (h[:8] == b"\x89PNG\r\n\x1a\n" or h[:3] == b"\xff\xd8\xff" or h[:4] == b"GIF8"
            or (h[:4] == b"RIFF" and h[8:12] == b"WEBP") or h[:2] == b"BM" or h[:4] in (b"II*\0", b"MM\0*"))


def _decode_exif(v):
    if isinstance(v, bytes):
        if v[:8] in (b"ASCII\0\0\0", b"UNICODE\0", b"\0\0\0\0\0\0\0\0"):
            return v[8:].decode("utf-16" if v[:8] == b"UNICODE\0" else "latin-1", "ignore").strip("\0 ")
        if v[1:2] == b"\0":
            return v.decode("utf-16-le", "ignore").strip("\0 ")
        return v.decode("utf-8", "ignore").strip("\0 ")
    if isinstance(v, tuple) and all(isinstance(x, int) for x in v):
        return bytes(v).decode("utf-16-le", "ignore").strip("\0 ")
    return str(v)


def _trailing(data):
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        i = data.rfind(b"IEND")
        return data[i + 8:] if i != -1 else b""
    if data[:2] == b"\xff\xd8":
        i = data.rfind(b"\xff\xd9")
        return data[i + 2:] if i != -1 else b""
    if data[:4] == b"GIF8":
        i = data.rfind(b"\x3b")
        return data[i + 1:] if i != -1 and i > len(data) - 4096 else b""
    return b""


def _stem(label):
    tail = re.sub(r"[^\w.-]+", "_", label)[-50:].strip("_")
    return f"{tail}_{hashlib.sha1(label.encode('utf-8')).hexdigest()[:6]}"


def _save(img, views_dir, stem, suffix):
    if not views_dir:
        return None
    os.makedirs(views_dir, exist_ok=True)
    p = os.path.join(views_dir, f"{stem}_{suffix}.png")
    img.save(p)
    return p


def _metadata(img):
    meta = []
    for k, v in (img.info or {}).items():
        if k in SKIP_INFO:
            continue
        if isinstance(v, bytes):
            v = v.decode("utf-8", "ignore")
        if isinstance(v, str) and v.strip():
            if "xmpmeta" in v or str(k).lower().startswith("xml"):
                v = " ".join(re.sub(r"<[^>]+>", " ", v).split())
            meta.append((str(k), v))
    try:
        ex = img.getexif()
        items = dict(ex)
        try:
            items.update(ex.get_ifd(0x8769))
        except Exception:
            pass
        for tag, v in items.items():
            if tag in EXIF_TEXT_TAGS:
                s = _decode_exif(v)
                if s and len(s.strip()) > 2:
                    meta.append((f"EXIF {EXIF_TEXT_TAGS[tag]}", s))
    except Exception:
        pass
    return meta


def _faint(img):
    """Return (flagged, reveal_image). Faint = 1-24 grey levels from the dominant
    background, at least 8 px away from any clearly visible mark (so anti-aliasing
    and JPEG ringing, which stays inside 8x8 blocks, around ordinary text do not
    count). Faint text squeezed within 8 px of visible text is left to the visual read."""
    w, h = img.size
    if max(w, h) > 1600:
        f = 1600 / max(w, h)
        img = img.resize((max(1, int(w * f)), max(1, int(h * f))), Image.LANCZOS)
    gray = img.convert("RGB").convert("L")
    hist = gray.histogram()
    n = sum(hist)
    bg = max(range(256), key=hist.__getitem__)
    diff = gray.point([abs(i - bg) for i in range(256)])
    strong_near = diff.point([255 if d > 60 else 0 for d in range(256)]).filter(ImageFilter.MaxFilter(17))
    faint = diff.point([255 if 1 <= d <= 24 else 0 for d in range(256)])
    isolated = ImageChops.subtract(faint, strong_near).histogram()[255]
    reveal = diff.point([255 - min(255, d * 40) for d in range(256)])
    return hist[bg] / n > 0.30 and isolated > 0.002 * n, reveal, isolated


def scan_image(data, label, watch=None, views_dir=None):
    if Image is None:
        return [finding("medium", "Not scanned: image (Pillow not installed)", label, detail="pip install pillow", source="scan")]
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception as e:
        return [finding("medium", "Not scanned: image could not be decoded", label, str(e)[:200], source="scan")]
    findings, views = [], []
    stem = _stem(label)

    for k, v in _metadata(img):
        findings += scan_text(v, f"{label} › metadata '{k}'", hidden=True,
                              hidden_reason="image metadata (not visible in the picture)", watch=watch,
                              source="image-meta", report_plain_hidden=len(v) > 60, min_hidden_len=8)

    tail = _trailing(data)
    if len(tail) > 16 and tail.strip(b"\0\r\n "):
        findings.append(finding("medium", f"{len(tail)} bytes of data appended after the end of the image", label,
                                category="hidden-content", hidden=True, source="image",
                                detail="Image viewers ignore it; text extractors and some pipelines do not"))
        txt = "\n".join(m.decode("latin-1") for m in re.findall(rb"[\x20-\x7e\t\r\n]{8,}", tail))
        if txt:
            findings += scan_text(txt, f"{label} › appended data", hidden=True, hidden_reason="data after end of image",
                                  watch=watch, source="image", min_hidden_len=3)

    w, h = img.size
    if max(w, h) < MIN_VISUAL:
        return findings  # too small to carry readable text; metadata already checked
    frame = img.convert("RGB")
    p = _save(frame, views_dir, stem, "image")
    if p:
        views.append(p)
    flagged, reveal, count = _faint(frame)
    if flagged or views_dir:
        rp = _save(reveal, views_dir, stem, "reveal-faint")
        if rp:
            views.append(rp)
    if flagged:
        findings.append(finding("medium", "Faint marks close to the background colour (possible low-contrast hidden text)",
                                label, category="hidden-content", hidden=True, source="image-pixels",
                                detail=f"{count} near-background pixels away from any visible mark; look at the "
                                       f"reveal view: {views[-1] if views else 'run with --views-dir to save it'}"))
    findings.append(finding("info", "Image needs a visual read", label, source="image",
                            detail=(f"{w}x{h}px. Look at it, then scan any text you read with scan.py --text. Views: "
                                    + (", ".join(views) if views else "none saved; pass --views-dir"))))
    return findings


def scan_data_uris(text, label, watch=None, views_dir=None):
    """Decode base64 data: URI images embedded in HTML, Markdown, JSON or text."""
    findings = []
    for i, m in enumerate(DATA_URI_RX.finditer(text), 1):
        if i > 50:
            findings.append(finding("medium", "Not fully scanned: only the first 50 embedded data: images", label, source="scan"))
            break
        line = text.count("\n", 0, m.start()) + 1
        loc = f"{label}, line {line}, embedded data: image #{i}"
        try:
            raw = base64.b64decode(re.sub(r"\s+", "", m.group(2)) + "==", validate=False)
        except (binascii.Error, ValueError):
            continue
        if m.group(1).lower() == "svg+xml":
            from fmt_html import scan_html
            findings += scan_html(raw.decode("utf-8", "ignore"), loc, watch)
        else:
            findings += scan_image(raw, loc, watch, views_dir)
    return findings
